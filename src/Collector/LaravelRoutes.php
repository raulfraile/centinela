<?php

declare(strict_types=1);

namespace Centinela\Collector;

use Centinela\Taint\FactRecorder;
use Centinela\Taint\Facts;
use Centinela\Taint\Kind;
use Centinela\Taint\Pattern;
use Centinela\Taint\RouteFact;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\NodeFinder;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Type\Type;
use PHPStan\Type\TypeCombinator;

/**
 * Routes of Laravel, such as Route::get('/users/{id}', [UserController::class, 'show']).
 */
final class LaravelRoutes
{
    /** Methods that add a route, and the position of its action */
    private const VERBS = [
        'get' => 1, 'post' => 1, 'put' => 1, 'patch' => 1, 'delete' => 1, 'options' => 1, 'any' => 1, 'match' => 2,
        'resource' => 1, 'apiresource' => 1, 'singleton' => 1, 'apisingleton' => 1,
    ];

    private const RESOURCES = ['resource' => true, 'apiresource' => true, 'singleton' => true, 'apisingleton' => true];

    private const RESOURCE_METHODS = ['index', 'create', 'store', 'show', 'edit', 'update', 'destroy'];

    /** Requirements that only accept letters, numbers and hyphens, or values that are in the code */
    private const HARMLESS = [
        'wherenumber' => true, 'wherealpha' => true, 'wherealphanumeric' => true, 'whereuuid' => true, 'whereulid' => true, 'wherein' => true,
    ];

    private const CLASSES = [
        'Illuminate\Support\Facades\Route', 'Illuminate\Routing\Router', 'Illuminate\Routing\RouteRegistrar', 'Illuminate\Contracts\Routing\Registrar',
    ];

    private ReflectionProvider $reflectionProvider;
    /** @var array<Node> code of the current file */
    private array $nodes = [];
    /** @var list<array{int, int, string}>|null start, end and class of the groups of routes with a controller */
    private ?array $groups = null;

    public function __construct(ReflectionProvider $reflectionProvider)
    {
        $this->reflectionProvider = $reflectionProvider;
    }

    /**
     * @param array<Node> $nodes
     */
    public function startFile(array $nodes): void
    {
        $this->nodes = $nodes;
        $this->groups = null;
    }

    public function record(Expr $node, Scope $scope, Facts $facts): void
    {
        if (!($node instanceof Expr\MethodCall || $node instanceof Expr\StaticCall) || !$node->name instanceof Node\Identifier || $node->isFirstClassCallable()) {
            return;
        }
        $name = $node->name->toLowerString();
        if ($node instanceof Expr\MethodCall && ('where' === $name || isset(self::HARMLESS[$name]))) {
            $this->recordRequirement($node, $name, $scope, $facts);

            return;
        }
        if (!isset(self::VERBS[$name]) || !self::isRouter($node, $scope)) {
            return;
        }

        $arguments = $node->getArgs();
        $action = $arguments[self::VERBS[$name]]->value ?? null;
        if (null === $action) {
            return;
        }
        $route = new RouteFact([]);
        if (!isset(self::RESOURCES[$name])) {
            foreach ($scope->getType($arguments[self::VERBS[$name] - 1]->value)->getConstantStrings() as $path) {
                // {name}, {name?}, {name:column}
                preg_match_all('/\{(\w+)[^}]*\}/', $path->getValue(), $matches);
                $route->placeholders += array_fill_keys($matches[1], Kind::INPUT & ~Kind::PATH);
            }
        }

        if ($action instanceof Expr\Closure || $action instanceof Expr\ArrowFunction) {
            $route->closure = $action;
            foreach (array_values($action->params) as $position => $parameter) {
                if ($parameter->var instanceof Expr\Variable && is_string($parameter->var->name) && self::isText($parameter->type)) {
                    $route->parameters[$position] = $parameter->var->name;
                }
            }
        } else {
            foreach (self::methods($scope->getType($action), isset(self::RESOURCES[$name]), $this->controllerOf($node)) as [$class, $method]) {
                $this->addMethod($route, $class, $method);
            }
        }
        if ([] !== $route->methods || [] !== $route->parameters) {
            $facts->addRoute($node, $route);
        }
    }

    /**
     * The class of Route::controller(UserController::class)->group(...), whose routes only have the name of the method.
     *
     * PHPStan visits the routes before the group, so it is found in the code of the file.
     */
    private function controllerOf(Expr $node): ?string
    {
        if (null === $this->groups) {
            $this->groups = [];
            /** @var Expr\MethodCall $group */
            foreach ((new NodeFinder())->find($this->nodes, static fn(Node $inner): bool => $inner instanceof Expr\MethodCall && $inner->name instanceof Node\Identifier && 'group' === $inner->name->toLowerString()) as $group) {
                $controller = self::controller($group->var);
                if (null !== $controller) {
                    $this->groups[] = [$group->var->getEndFilePos(), $group->getEndFilePos(), $controller];
                }
            }
        }

        $controller = null;
        foreach ($this->groups as [$start, $end, $class]) {
            // The last one is the innermost
            if ($start < $node->getStartFilePos() && $node->getEndFilePos() < $end) {
                $controller = $class;
            }
        }

        return $controller;
    }

    private static function controller(Expr $node): ?string
    {
        while ($node instanceof Expr\MethodCall || $node instanceof Expr\StaticCall) {
            $class = $node->isFirstClassCallable() ? null : $node->getArgs()[0]->value ?? null;
            if ($node->name instanceof Node\Identifier && 'controller' === $node->name->toLowerString() && $class instanceof Expr\ClassConstFetch && $class->class instanceof Node\Name) {
                return $class->class->toString();
            }
            if ($node instanceof Expr\StaticCall) {
                return null;
            }
            $node = $node->var;
        }

        return null;
    }

    /**
     * ->where('id', '[0-9]+'), ->where(['id' => '[0-9]+']) and ->whereNumber('id'), after the route.
     */
    private function recordRequirement(Expr\MethodCall $node, string $name, Scope $scope, Facts $facts): void
    {
        $route = $node->var;
        while (!($route instanceof Expr\MethodCall || $route instanceof Expr\StaticCall) || !$route->name instanceof Node\Identifier || !isset(self::VERBS[$route->name->toLowerString()])) {
            if (!$route instanceof Expr\MethodCall) {
                return;
            }
            $route = $route->var;
        }
        $arguments = $node->getArgs();
        if (!isset($arguments[0]) || !self::isRouter($route, $scope)) {
            return;
        }

        $first = $scope->getType($arguments[0]->value);
        foreach ($first->getConstantStrings() as $parameter) {
            $kinds = 0;
            if ('where' === $name) {
                $patterns = isset($arguments[1]) ? $scope->getType($arguments[1]->value)->getConstantStrings() : [];
                $kinds = 1 === count($patterns) ? Pattern::allowed($patterns[0]->getValue()) : Kind::INPUT;
            }
            $facts->addRequirement($route, $parameter->getValue(), $kinds);
        }
        foreach ($first->getConstantArrays() as $array) {
            foreach ($array->getKeyTypes() as $index => $key) {
                $values = $array->getValueTypes()[$index]->getConstantStrings();
                if ('where' === $name) {
                    $facts->addRequirement($route, (string) $key->getValue(), 1 === count($values) ? Pattern::allowed($values[0]->getValue()) : Kind::INPUT);
                } elseif (1 === count($values)) {
                    $facts->addRequirement($route, $values[0]->getValue(), 0);
                }
            }
        }
    }

    /**
     * @param Expr\MethodCall|Expr\StaticCall $node
     */
    private static function isRouter(Expr $node, Scope $scope): bool
    {
        if ($node instanceof Expr\MethodCall) {
            $type = $scope->getType($node->var);
        } else {
            $type = $node->class instanceof Node\Name ? $scope->resolveTypeByName($node->class) : $scope->getType($node->class);
        }
        foreach ($type->getObjectClassReflections() as $class) {
            foreach (self::CLASSES as $router) {
                if ($class->is($router)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Class and method of [UserController::class, 'show'], UserController::class or 'UserController@show'.
     *
     * @return list<array{string, string}>
     */
    private static function methods(Type $action, bool $isResource, ?string $controller): array
    {
        $methods = [];
        foreach ($action->getConstantStrings() as $text) {
            if (null !== $controller && 1 === preg_match('/^\w+$/', $text->getValue())) {
                $methods[] = [$controller, $text->getValue()];
                continue;
            }
            [$class, $method] = explode('@', $text->getValue(), 2) + [1 => '__invoke'];
            foreach ($isResource ? self::RESOURCE_METHODS : [$method] as $name) {
                $methods[] = [$class, $name];
            }
        }
        foreach ($action->getConstantArrays() as $array) {
            $values = $array->getValueTypes();
            if (2 !== count($values)) {
                continue;
            }
            foreach ($values[0]->getConstantStrings() as $class) {
                foreach ($values[1]->getConstantStrings() as $method) {
                    $methods[] = [$class->getValue(), $method->getValue()];
                }
            }
        }

        return $methods;
    }

    private function addMethod(RouteFact $route, string $class, string $name): void
    {
        if ('' === $class || !$this->reflectionProvider->hasClass($class)) {
            return;
        }
        $reflection = $this->reflectionProvider->getClass($class);
        if (!$reflection->hasNativeMethod($name)) {
            return;
        }
        $method = $reflection->getNativeMethod($name);
        $parameters = [];
        foreach ($method->getVariants()[0]->getParameters() as $position => $parameter) {
            $type = TypeCombinator::removeNull($parameter->getNativeType());
            // A model in the place of a placeholder comes from the database, and other objects from the container
            if (!$type->isObject()->yes() && !FactRecorder::isSafe($type)) {
                $parameters[$position] = $parameter->getName();
            }
        }
        if ([] !== $parameters) {
            $short = substr((string) strrchr('\\'.$reflection->getName(), '\\'), 1);
            $route->methods[] = [strtolower($method->getDeclaringClass()->getName().'::'.$name), $short.'::'.$method->getName().'()', $parameters];
        }
    }

    private static function isText(?Node $type): bool
    {
        if ($type instanceof Node\NullableType) {
            $type = $type->type;
        }

        return null === $type || ($type instanceof Node\Identifier && in_array($type->toLowerString(), ['string', 'mixed'], true));
    }
}
