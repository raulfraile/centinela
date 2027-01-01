<?php

declare(strict_types=1);

namespace Centinela\Collector;

use Centinela\Parser\EndOfFileVisitor;
use Centinela\Taint\FactRecorder;
use Centinela\Taint\Facts;
use Centinela\Taint\Interpreter;
use Centinela\Taint\Kind;
use Centinela\Taint\Names;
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
    /** @var array<string, Node\Stmt\Function_> by name */
    private array $functions = [];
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
            $this->functions = [];
            $this->methods = [];
            /** @var array<Node\Stmt> $statements */
            $statements = $node->getNodes();
            $this->statements = $statements;
            $this->routes->startFile($statements);

            return null;
        }

        if ($node instanceof Node\Expr) {
            $facts = $this->facts($scope);
            $this->recorder->record($node, $scope, $facts);
            $this->routes->record($node, $scope, $facts);
            if (!self::mayEnd($node)) {
                return null;
            }
        }

        if ($node instanceof Node\Stmt\Foreach_) {
            $this->recorder->recordLoop($node, $scope, $this->facts($scope));

            return null;
        }

        if ($node instanceof InFunctionNode) {
            $this->functions[$node->getFunctionReflection()->getName()] = $node->getOriginalNode();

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
            $interpreter = $this->interpreter($class->getName().'::'.$method->name->name, $scope);
            foreach ($this->input->properties($method, $scope) as $property => $taint) {
                $interpreter->addProperty($property, $taint);
            }

            $input = $this->input->parameters($method, $scope);
            foreach (array_values($method->params) as $position => $parameter) {
                if (0 === $parameter->flags || !$parameter->var instanceof Node\Expr\Variable || !is_string($parameter->var->name)) {
                    continue;
                }
                $property = $parameter->var->name;
                if ($class->hasNativeProperty($property) && !FactRecorder::isFixed($class->getNativeProperty($property)->getNativeType())) {
                    $kinds = FactRecorder::isSafe($class->getNativeProperty($property)->getNativeType()) ? Kind::NATURE : Kind::ANY;
                    $taint = Taint::from(new Origin(Origin::PARAMETER, (string) $position, $kinds));
                    if (Names::isUnpredictable($property)) {
                        $interpreter->addSink('$'.$property, $parameter->getStartLine(), Kind::WEAK_RANDOM, $taint);
                        $taint = $taint->remove(Kind::WEAK_RANDOM);
                    }
                    $interpreter->addProperty($class->getName().'::$'.$property, isset($input[$property]) ? $taint->union($input[$property]->keep($kinds)) : $taint);
                }
            }

            return $this->data($interpreter->run($node->getStatements(), $method->params, $input));
        }

        if ($node instanceof FunctionReturnStatementsNode) {
            $function = $scope->getFunctionName();
            if (null === $function) {
                return null;
            }
            $interpreter = $this->interpreter($function, $scope);
            $original = $this->functions[$function] ?? null;
            if (null === $original) {
                return $this->data($interpreter->run($node->getStatements()));
            }

            return $this->data($interpreter->run($node->getStatements(), $original->params, $this->input->declared($original->params, $original->getDocComment(), $scope)));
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
        // The code of a file keeps its name, that is a path
        $id = 0 === strpos($function, Summary::FILE) ? $function : strtolower($function);

        return new Interpreter($this->specification, $this->facts($scope), $id, self::file($scope), substr((string) strrchr(':'.str_replace('\\', ':', $function), ':'), 1));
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
