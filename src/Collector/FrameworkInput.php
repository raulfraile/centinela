<?php

declare(strict_types=1);

namespace Centinela\Collector;

use Centinela\Taint\FactRecorder;
use Centinela\Taint\Kind;
use Centinela\Taint\Origin;
use Centinela\Taint\Taint;
use PhpParser\Node;
use PhpParser\Node\Stmt\ClassMethod;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;

/**
 * User input that Symfony gives directly to the parameters of a controller.
 */
final class FrameworkInput
{
    private const ROUTES = [
        'symfony\component\routing\attribute\route' => true,
        'symfony\component\routing\annotation\route' => true,
    ];

    /** Attributes of parameters that take their value from the request, and their description */
    private const VALUES = [
        'symfony\component\httpkernel\attribute\mapqueryparameter' => 'query parameter',
        'symfony\component\httpkernel\attribute\mapuploadedfile' => 'uploaded file',
    ];

    /** Attributes of parameters whose object is filled from the request */
    private const OBJECTS = [
        'symfony\component\httpkernel\attribute\mapquerystring' => 'query string',
        'symfony\component\httpkernel\attribute\maprequestpayload' => 'request payload',
    ];

    private ReflectionProvider $reflectionProvider;

    public function __construct(ReflectionProvider $reflectionProvider)
    {
        $this->reflectionProvider = $reflectionProvider;
    }

    /**
     * Input of the parameters, by name.
     *
     * @return array<string, Taint>
     */
    public function parameters(ClassMethod $method, Scope $scope): array
    {
        $placeholders = null;
        $input = [];
        foreach ($method->params as $parameter) {
            if (!$parameter->var instanceof Node\Expr\Variable || !is_string($parameter->var->name)) {
                continue;
            }
            $name = $parameter->var->name;
            foreach (self::attributes($parameter->attrGroups) as $attribute => $unused) {
                if (isset(self::VALUES[$attribute])) {
                    $input[$name] = $this->source(self::VALUES[$attribute].' "'.$name.'"', $parameter, $scope);
                }
            }

            $placeholders = $placeholders ?? $this->placeholders($method);
            // An object in the place of a placeholder comes from the database
            if (isset($placeholders[$name]) && self::isText($parameter->type)) {
                $input[$name] = $this->source('route parameter "'.$name.'"', $parameter, $scope);
            }
        }

        return $input;
    }

    /**
     * Input of the properties of the objects that Symfony creates.
     *
     * @return array<string, Taint>
     */
    public function properties(ClassMethod $method, Scope $scope): array
    {
        $input = [];
        foreach ($method->params as $parameter) {
            if (!$parameter->type instanceof Node\Name && !($parameter->type instanceof Node\NullableType && $parameter->type->type instanceof Node\Name)) {
                continue;
            }
            foreach (self::attributes($parameter->attrGroups) as $attribute => $unused) {
                if (!isset(self::OBJECTS[$attribute])) {
                    continue;
                }
                $type = $parameter->type instanceof Node\NullableType ? $parameter->type->type : $parameter->type;
                $class = $type->toString();
                if (!$this->reflectionProvider->hasClass($class)) {
                    continue;
                }
                foreach ($this->reflectionProvider->getClass($class)->getNativeReflection()->getProperties() as $property) {
                    $declaring = $this->reflectionProvider->getClass($property->getDeclaringClass()->getName());
                    if (!$property->isStatic() && !FactRecorder::isSafe($declaring->getNativeProperty($property->getName())->getNativeType())) {
                        $input[$declaring->getName().'::$'.$property->getName()] = $this->source(self::OBJECTS[$attribute].' "'.$property->getName().'"', $parameter, $scope);
                    }
                }
            }
        }

        return $input;
    }

    private function source(string $label, Node $node, Scope $scope): Taint
    {
        return Taint::from(new Origin(Origin::SOURCE, $label, Kind::INPUT, [], [[$scope->getFile(), $node->getStartLine(), $label]]));
    }

    /**
     * Names between braces in the routes of a method.
     *
     * @return array<string, true>
     */
    private function placeholders(ClassMethod $method): array
    {
        $names = [];
        foreach (self::attributes($method->attrGroups) as $attribute => $nodes) {
            if (!isset(self::ROUTES[$attribute])) {
                continue;
            }
            foreach ($nodes as $node) {
                foreach ($node->args as $position => $argument) {
                    if (null === $argument->name ? 0 === $position : 'path' === $argument->name->name) {
                        $names += self::names($argument->value);
                    }
                }
            }
        }

        return $names;
    }

    /**
     * @return array<string, true>
     */
    private static function names(Node\Expr $path): array
    {
        if ($path instanceof Node\Expr\Array_) {
            $names = [];
            foreach ($path->items as $item) {
                $names += self::names($item->value);
            }

            return $names;
        }
        if (!$path instanceof Node\Scalar\String_) {
            return [];
        }

        // {name}, {name<requirement>}, {name?default}, {!name}. A strict requirement leaves only safe characters.
        preg_match_all('/\{!?(\w+)(?:<((?:[^<>{}]|\{\d+(?:,\d*)?\})*)>)?[^}]*\}/', $path->value, $matches, PREG_SET_ORDER);
        $names = [];
        foreach ($matches as $match) {
            if (0 === preg_match('/^(?:\\\\[dw]|\[[a-zA-Z0-9_-]+\]|[a-zA-Z0-9_|-])(?:\+|\{[\d,]+\}|[a-zA-Z0-9_|-])*$/', $match[2] ?? '')) {
                $names[$match[1]] = true;
            }
        }

        return $names;
    }

    private static function isText(?Node $type): bool
    {
        if ($type instanceof Node\NullableType) {
            $type = $type->type;
        }

        return null === $type || ($type instanceof Node\Identifier && in_array($type->toLowerString(), ['string', 'mixed'], true));
    }

    /**
     * @param array<Node\AttributeGroup> $groups
     *
     * @return array<string, list<Node\Attribute>>
     */
    private static function attributes(array $groups): array
    {
        $attributes = [];
        foreach ($groups as $group) {
            foreach ($group->attrs as $attribute) {
                $attributes[$attribute->name->toLowerString()][] = $attribute;
            }
        }

        return $attributes;
    }
}
