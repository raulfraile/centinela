<?php

declare(strict_types=1);

namespace Centinela\Rule\Misuse;

use Centinela\Taint\Arguments;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Type\Constant\ConstantStringType;
use PHPStan\Type\ObjectType;
use PHPStan\Type\Type;

/**
 * A call to a function or method, with its arguments by position or by name.
 */
final class Call
{
    /** Function in lower case, or null if it is a method */
    public ?string $function = null;
    /** Method in lower case */
    public ?string $method = null;
    private ?Type $class = null;
    private Expr\CallLike $node;
    private Scope $scope;

    private function __construct(Expr\CallLike $node, Scope $scope)
    {
        $this->node = $node;
        $this->scope = $scope;
    }

    public static function from(Expr\CallLike $node, Scope $scope, ReflectionProvider $reflectionProvider): ?self
    {
        if (null === Arguments::complete($node)) {
            return null;
        }

        $call = new self($node, $scope);
        if ($node instanceof Expr\FuncCall) {
            if (!$node->name instanceof Node\Name) {
                return null;
            }
            $call->function = strtolower($reflectionProvider->resolveFunctionName($node->name, $scope) ?? $node->name->toString());
        } elseif ($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall) {
            if (!$node->name instanceof Node\Identifier) {
                return null;
            }
            $call->method = $node->name->toLowerString();
            $call->class = $scope->getType($node->var);
        } elseif ($node instanceof Expr\StaticCall) {
            if (!$node->name instanceof Node\Identifier) {
                return null;
            }
            $call->method = $node->name->toLowerString();
            $call->class = $node->class instanceof Node\Name ? $scope->resolveTypeByName($node->class) : $scope->getType($node->class);
        } elseif ($node instanceof Expr\New_) {
            $call->method = '__construct';
            $call->class = $node->class instanceof Node\Name ? $scope->resolveTypeByName($node->class) : $scope->getType($node);
        } else {
            return null;
        }

        return $call;
    }

    public function isMethodOf(string $class): bool
    {
        return null !== $this->class && (new ObjectType($class))->isSuperTypeOf($this->class)->yes();
    }

    public function argument(int $position, string $name): ?Expr
    {
        foreach (array_values($this->node->getArgs()) as $index => $argument) {
            if ($argument->unpack) {
                return null;
            }
            if (null !== $argument->name ? $argument->name->name === $name : $index === $position) {
                return $argument->value;
            }
        }

        return null;
    }

    public function type(int $position, string $name): ?Type
    {
        $argument = $this->argument($position, $name);

        return null !== $argument ? $this->scope->getType($argument) : null;
    }

    /**
     * Whether there is something like "...$arguments", so that the arguments are not known.
     */
    public function isUnpacked(): bool
    {
        foreach ($this->node->getArgs() as $argument) {
            if ($argument->unpack) {
                return true;
            }
        }

        return false;
    }

    /**
     * Type of an option of an array, if the array always has it.
     */
    public static function option(?Type $options, string $name): ?Type
    {
        $key = new ConstantStringType($name);
        if (null === $options || !$options->isArray()->yes() || !$options->hasOffsetValueType($key)->yes()) {
            return null;
        }

        return $options->getOffsetValueType($key);
    }

    /**
     * Whether all the options of an array are known.
     */
    public static function isKnown(Type $options): bool
    {
        return [] !== $options->getConstantArrays();
    }

    /**
     * Whether a value is always false, 0 or null.
     */
    public static function isOff(Type $type): bool
    {
        return $type->toBoolean()->isFalse()->yes();
    }
}
