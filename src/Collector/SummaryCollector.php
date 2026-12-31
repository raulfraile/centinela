<?php

declare(strict_types=1);

namespace Centinela\Collector;

use Centinela\Parser\EndOfFileVisitor;
use Centinela\Taint\FactRecorder;
use Centinela\Taint\Facts;
use Centinela\Taint\Interpreter;
use Centinela\Taint\Kind;
use Centinela\Taint\Origin;
use Centinela\Taint\Specification;
use Centinela\Taint\Summary;
use Centinela\Taint\Taint;
use PhpParser\Node;
use PHPStan\Analyser\Scope;
use PHPStan\Collectors\Collector;
use PHPStan\Node\FileNode;
use PHPStan\Node\FunctionReturnStatementsNode;
use PHPStan\Node\InClassMethodNode;
use PHPStan\Node\InFunctionNode;
use PHPStan\Node\MethodReturnStatementsNode;
use PHPStan\Node\UnreachableStatementNode;

/**
 * Summarizes what each function does with its values.
 *
 * It keeps state while a file is analysed: first come the expressions of a function, and then its end.
 *
 * @phpstan-import-type SummaryData from Summary
 *
 * @implements Collector<Node, SummaryData>
 */
final class SummaryCollector implements Collector
{
    private FactRecorder $recorder;
    private Specification $specification;
    private FrameworkInput $input;
    private LaravelRoutes $routes;

    /** @var array<string, Facts> by file, as traits are analysed within the file of their class */
    private array $facts = [];
    /** @var array<string, Node\Stmt\ClassMethod> by class and name */
    private array $methods = [];
    /** @var array<string, array<Node\Param>> by function */
    private array $parameters = [];
    /** @var array<Node\Stmt>|null code outside of functions that is not summarized yet */
    private ?array $statements = null;

    public function __construct(FactRecorder $recorder, Specification $specification, FrameworkInput $input, LaravelRoutes $routes)
    {
        $this->recorder = $recorder;
        $this->specification = $specification;
        $this->input = $input;
        $this->routes = $routes;
    }

    public function getNodeType(): string
    {
        return Node::class;
    }

    public function processNode(Node $node, Scope $scope)
    {
        if ($node instanceof FileNode) {
            $this->facts = [];
            $this->parameters = [];
            $this->methods = [];
            /** @var array<Node\Stmt> $statements */
            $statements = $node->getNodes();
            $this->statements = $statements;
            $this->routes->startFile($statements);

            return null;
        }

        if ($node instanceof Node\Expr) {
            $this->recorder->record($node, $scope, $this->facts($scope));
            $this->routes->record($node, $scope, $this->facts($scope));
        }

        if ($node instanceof Node\Stmt\Foreach_) {
            $this->recorder->recordLoop($node, $scope, $this->facts($scope));

            return null;
        }

        if ($node instanceof InFunctionNode) {
            $this->parameters[$node->getFunctionReflection()->getName()] = $node->getOriginalNode()->params;

            return null;
        }

        if ($node instanceof InClassMethodNode) {
            $this->methods[$node->getClassReflection()->getName().'::'.$node->getMethodReflection()->getName()] = $node->getOriginalNode();

            return null;
        }

        if ($node instanceof MethodReturnStatementsNode) {
            $class = $scope->getClassReflection();
            $method = null !== $class ? $this->methods[$class->getName().'::'.$scope->getFunctionName()] ?? null : null;
            if (null === $class || null === $method) {
                return null;
            }
            $interpreter = $this->interpreter(strtolower($class->getName().'::'.$method->name->name), $scope);
            foreach ($this->input->properties($method, $scope) as $property => $taint) {
                $interpreter->addProperty($property, $taint);
            }

            foreach (array_values($method->params) as $position => $parameter) {
                if (0 === $parameter->flags || !$parameter->var instanceof Node\Expr\Variable || !is_string($parameter->var->name)) {
                    continue;
                }
                $property = $parameter->var->name;
                if ($class->hasNativeProperty($property) && !FactRecorder::isSafe($class->getNativeProperty($property)->getNativeType())) {
                    $interpreter->addProperty($class->getName().'::$'.$property, Taint::from(new Origin(Origin::PARAMETER, (string) $position, Kind::ANY)));
                }
            }

            return $this->data($interpreter->run($node->getStatements(), $method->params, $this->input->parameters($method, $scope)));
        }

        if ($node instanceof FunctionReturnStatementsNode) {
            $function = $scope->getFunctionName();
            if (null === $function) {
                return null;
            }
            $interpreter = $this->interpreter(strtolower($function), $scope);

            return $this->data($interpreter->run($node->getStatements(), $this->parameters[$function] ?? []));
        }

        if (null !== $this->statements && null === $scope->getFunction() && !$scope->isInAnonymousFunction() && !$scope->isInClass() && self::mayEnd($node)) {
            return $this->data($this->interpreter(Summary::FILE.$scope->getFile(), $scope)->run($this->statements));
        }

        return null;
    }

    /**
     * Whether the code outside of functions may end here. PHPStan does not tell when it is the last time, so the file is
     * summarized each time and the last summary counts.
     */
    private static function mayEnd(Node $node): bool
    {
        return $node instanceof UnreachableStatementNode
            || $node instanceof Node\Expr\Exit_
            || $node instanceof Node\Expr\Throw_
            || $node instanceof Node\Stmt\Return_
            || ($node instanceof Node\Stmt\Nop && true === $node->getAttribute(EndOfFileVisitor::ATTRIBUTE));
    }

    private function interpreter(string $function, Scope $scope): Interpreter
    {
        return new Interpreter($this->specification, $this->facts($scope), $function, self::file($scope));
    }

    /**
     * @return SummaryData|null
     */
    private function data(Summary $summary): ?array
    {
        return $summary->isEmpty() ? null : $summary->toArray();
    }

    private function facts(Scope $scope): Facts
    {
        $file = self::file($scope);

        return $this->facts[$file] ?? $this->facts[$file] = new Facts();
    }

    private static function file(Scope $scope): string
    {
        if ($scope->isInTrait()) {
            return $scope->getTraitReflection()->getFileName() ?? $scope->getFile();
        }

        return $scope->getFile();
    }
}
