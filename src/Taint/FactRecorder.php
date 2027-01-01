<?php

declare(strict_types=1);

namespace Centinela\Taint;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ClassReflection;
use PHPStan\Reflection\ParametersAcceptor;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Type\NeverType;
use PHPStan\Type\ObjectType;
use PHPStan\Type\Type;
use PHPStan\Type\TypeCombinator;
use PHPStan\Type\UnionType;

/**
 * Notes down what only the scope of PHPStan knows, for the interpreter that runs at the end of each function.
 */
final class FactRecorder
{
    private const MODEL = 'Illuminate\Database\Eloquent\Model';
    private const MODEL_QUERY = 'Illuminate\Database\Eloquent\Builder';

    private ReflectionProvider $reflectionProvider;
    private Specification $specification;
    /** @var array<string, list<string>> by class */
    private array $ancestors = [];

    public function __construct(ReflectionProvider $reflectionProvider, Specification $specification)
    {
        $this->reflectionProvider = $reflectionProvider;
        $this->specification = $specification;
    }

    public function record(Expr $node, Scope $scope, Facts $facts): void
    {
        if ($node instanceof Expr\Variable) {
            if (is_string($node->name) && 'this' !== $node->name) {
                $facts->setSafe($node, self::safety($scope->getNativeType($node)));
            }
        } elseif ($node instanceof Expr\ArrayDimFetch) {
            $key = $node->dim;
            if (null !== $key) {
                $facts->setSafe($node, self::safety($scope->getNativeType($node)));
                $this->recordConstant($key, $scope, $facts);
            }
        } elseif ($node instanceof Expr\PropertyFetch || $node instanceof Expr\NullsafePropertyFetch) {
            $name = $node->name;
            if ($name instanceof Node\Identifier) {
                $facts->setSafe($node, self::safety($scope->getNativeType($node)));
                $this->recordProperty($node, $scope->getType($node->var), $name->name, $facts);
            }
        } elseif ($node instanceof Expr\StaticPropertyFetch) {
            $name = $node->name;
            if ($name instanceof Node\VarLikeIdentifier) {
                $facts->setSafe($node, self::safety($scope->getNativeType($node)));
                $type = $node->class instanceof Node\Name ? $scope->resolveTypeByName($node->class) : $scope->getType($node->class);
                $this->recordProperty($node, $type, $name->name, $facts);
            }
        } elseif ($node instanceof Expr\ClassConstFetch || $node instanceof Expr\ConstFetch) {
            $this->recordConstant($node, $scope, $facts);
        } elseif ($node instanceof Expr\BinaryOp\Pipe) {
            $facts->setSafe($node, self::safety($scope->getNativeType($node)));
        } elseif ($node instanceof Expr\CallLike) {
            $call = $this->call($node, $scope);
            if (null !== $call) {
                $facts->addCall($node, $call);
                if (null !== $call->specification) {
                    foreach (Arguments::all($node) as $argument) {
                        if (null !== $argument) {
                            $this->recordConstant($argument->value, $scope, $facts);
                            if ($call->specification->textOnly && $scope->getType($argument->value)->isArray()->yes()) {
                                $facts->setArray($argument->value);
                            }
                        }
                    }
                }
            }
            if (!$node instanceof Expr\New_ && null !== Arguments::complete($node)) {
                $facts->setSafe($node, self::safety($scope->getNativeType($node)));
            }
        }
    }

    /**
     * The keys of a list are numbers. Here the PHPDoc is trusted, as almost nobody checks the keys.
     */
    public function recordLoop(Node\Stmt\Foreach_ $node, Scope $scope, Facts $facts): void
    {
        if (null !== $node->keyVar && self::isSafe($scope->getType($node->expr)->getIterableKeyType())) {
            $facts->setSafeKeys($node->expr);
        }
    }

    /**
     * Whether no value of the type can carry an injection: numbers, booleans, and strings known beforehand.
     */
    public static function isSafe(Type $type): bool
    {
        if ($type instanceof UnionType) {
            foreach ($type->getTypes() as $inner) {
                if (!self::isSafe($inner)) {
                    return false;
                }
            }

            return true;
        }

        return $type->isInteger()->yes() || $type->isFloat()->yes() || $type->isNumericString()->yes() || self::isFixed($type);
    }

    /**
     * Whether the values of the type are written in the code.
     */
    public static function isFixed(Type $type): bool
    {
        if ($type instanceof UnionType) {
            foreach ($type->getTypes() as $inner) {
                if (!self::isFixed($inner)) {
                    return false;
                }
            }

            return true;
        }

        return $type->isBoolean()->yes() || $type->isNull()->yes() || $type->isEnum()->yes() || [] !== $type->getConstantStrings();
    }

    /**
     * 2 if the type is fixed, 1 if it is only safe, and 0 if it is not.
     */
    private static function safety(Type $type): int
    {
        if ($type instanceof UnionType) {
            $safety = 2;
            foreach ($type->getTypes() as $inner) {
                $safety = min($safety, self::safety($inner));
                if (0 === $safety) {
                    break;
                }
            }

            return $safety;
        }
        if ($type->isInteger()->yes() || $type->isFloat()->yes()) {
            return 1;
        }
        if (self::isFixed($type)) {
            return 2;
        }

        return $type->isNumericString()->yes() ? 1 : 0;
    }

    private function recordConstant(Expr $node, Scope $scope, Facts $facts): void
    {
        if ($node instanceof Node\Scalar || $node instanceof Expr\Array_ || $node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction) {
            return;
        }

        $values = $scope->getType($node)->getConstantScalarValues();
        if (1 === count($values) && (is_string($values[0]) || is_int($values[0]))) {
            $facts->setConstant($node, (string) $values[0]);
        }
    }

    private function recordProperty(Expr $node, Type $type, string $name, Facts $facts): void
    {
        foreach (TypeCombinator::removeNull($type)->getObjectClassReflections() as $class) {
            $source = $this->specification->property($this->withAncestors($class), $name);
            // From outside, a property that is not public is also read through __get()
            $isOwn = ($node instanceof Expr\PropertyFetch || $node instanceof Expr\NullsafePropertyFetch) && $node->var instanceof Expr\Variable && 'this' === $node->var->name;
            if ($class->hasNativeProperty($name) && ($isOwn || $class->getNativeProperty($name)->isPublic() || 0 === $this->specification->magicProperty($this->withAncestors($class)))) {
                $property = $class->getNativeProperty($name);
                if (!self::isFixed($property->getNativeType())) {
                    $source |= Names::annotated($property->getDocComment());
                    $facts->addProperty($node, $property->getDeclaringClass()->getName().'::$'.$name, $source);
                }

                return;
            }
            $source |= $this->specification->magicProperty($this->withAncestors($class));
            if (0 !== $source) {
                $facts->addProperty($node, $class->getName().'::$'.$name, $source);

                return;
            }
        }
    }

    private function call(Expr\CallLike $node, Scope $scope): ?CallFact
    {
        $call = null;
        if ($node instanceof Expr\FuncCall) {
            if (!$node->name instanceof Node\Name || !$this->reflectionProvider->hasFunction($node->name, $scope)) {
                return null;
            }
            $function = $this->reflectionProvider->getFunction($node->name, $scope);
            $call = new CallFact($function->getName().'()');
            $call->specification = $this->specification->function($function->getName());
            // The helpers of Laravel have common names, such as e(), that other projects use for their own functions
            $call->hasLaravel = $this->reflectionProvider->hasClass('Illuminate\Support\Facades\Facade');
            if (null === $call->specification && $call->hasLaravel) {
                $call->specification = $this->specification->function('laravel:'.$function->getName());
            }
            if (null === $call->specification && !$function->isBuiltin()) {
                $call->callees[] = strtolower($function->getName());
            }
            $this->mapArguments($call, $node, $function->getVariants());
            $call->source = Names::annotated($function->getDocComment());
        } elseif ($node instanceof Expr\New_) {
            if ($node->class instanceof Node\Name) {
                $call = $this->methodCall($node, $scope->resolveTypeByName($node->class), '__construct', $scope);
            } elseif ($node->class instanceof Node\Stmt\Class_) {
                $call = $this->methodCall($node, $scope->getType($node), '__construct', $scope);
            }

            return $call;
        } elseif ($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall) {
            if (!$node->name instanceof Node\Identifier) {
                return null;
            }
            $call = $this->methodCall($node, $scope->getType($node->var), $node->name->name, $scope);
            if (null === $call && $this->specification->hasMethod($node->name->name) && $this->isModelQuery($node->var, $scope)) {
                $call = $this->methodCall($node, new ObjectType(self::MODEL_QUERY), $node->name->name, $scope);
            }
        } elseif ($node instanceof Expr\StaticCall) {
            if (!$node->name instanceof Node\Identifier) {
                return null;
            }
            $type = $node->class instanceof Node\Name ? $scope->resolveTypeByName($node->class) : $scope->getType($node->class);
            $call = $this->methodCall($node, $type, $node->name->name, $scope);
        }

        if (null !== $call) {
            $call->never = $scope->getType($node) instanceof NeverType;
        }

        return $call;
    }

    /**
     * Whether an expression is a query that starts from a model of Laravel, as in User::where(...)->orderBy(...). Without
     * Larastan, PHPStan does not know the type of these calls, that go through __callStatic().
     */
    private function isModelQuery(Expr $node, Scope $scope): bool
    {
        while ($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall || $node instanceof Expr\StaticCall) {
            if ($node instanceof Expr\StaticCall) {
                $type = $node->class instanceof Node\Name ? $scope->resolveTypeByName($node->class) : $scope->getType($node->class);
            } else {
                $type = $scope->getType($node->var);
            }
            foreach (TypeCombinator::removeNull($type)->getObjectClassReflections() as $class) {
                if ($class->is(self::MODEL)) {
                    return $node->name instanceof Node\Identifier && !$class->hasNativeMethod($node->name->name);
                }
            }
            if ($node instanceof Expr\StaticCall) {
                return false;
            }
            $node = $node->var;
        }

        return false;
    }

    private function methodCall(Expr\CallLike $node, Type $type, string $name, Scope $scope): ?CallFact
    {
        $call = null;
        foreach (TypeCombinator::removeNull($type)->getObjectClassReflections() as $class) {
            $specification = null;
            if ($this->specification->hasMethod($name)) {
                // A class with its own constructor does not use the one of its parent
                $classes = '__construct' === $name && $class->hasNativeMethod($name) ? [$class->getNativeMethod($name)->getDeclaringClass()->getName()] : $this->withAncestors($class);
                $specification = $this->specification->method($classes, $name);
            }
            if (!$class->hasNativeMethod($name)) {
                if (null === $specification) {
                    continue;
                }
                $method = null;
            } else {
                $method = $class->getNativeMethod($name);
            }

            if (null === $call) {
                $short = $class->isAnonymous() ? 'class@anonymous' : substr((string) strrchr('\\'.$class->getName(), '\\'), 1);
                $call = new CallFact('__construct' === $name ? 'new '.$short.'()' : $short.'::'.(null !== $method ? $method->getName() : $name).'()');
                if (null !== $method) {
                    $this->mapArguments($call, $node, $method->getVariants());
                } else {
                    $this->mapArguments($call, $node, []);
                }
            }
            if (null !== $method) {
                $call->source |= Names::annotated($method->getDocComment());
            }
            if (null !== $specification) {
                $call->specification = $specification;
            } elseif (!$method->getDeclaringClass()->isBuiltin()) {
                $call->callees[] = strtolower($method->getDeclaringClass()->getName().'::'.$name);
            }
        }

        return $call;
    }

    /**
     * @param array<ParametersAcceptor> $variants
     */
    private function mapArguments(CallFact $call, Expr\CallLike $node, array $variants): void
    {
        $names = [];
        $variant = reset($variants);
        if (false !== $variant) {
            foreach ($variant->getParameters() as $position => $parameter) {
                $names[$parameter->getName()] = $position;
                if ($parameter->isVariadic()) {
                    $call->variadic = $position;
                }
                if ($parameter->passedByReference()->yes()) {
                    $call->references[$position] = true;
                }
            }
        }

        foreach (array_values($node->getRawArgs()) as $position => $argument) {
            $name = $argument instanceof Node\VariadicPlaceholder ? null : $argument->name;
            $call->positions[$position] = null !== $name ? $names[$name->name] ?? $position : $position;
        }
    }

    /**
     * @return list<string>
     */
    private function withAncestors(ClassReflection $class): array
    {
        return $this->ancestors[$class->getName()] ?? $this->ancestors[$class->getName()] = array_keys($class->getAncestors());
    }
}
