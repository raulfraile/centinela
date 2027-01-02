<?php

declare(strict_types=1);

namespace Centinela\Rule\Misuse;

use PhpParser\Node;
use PhpParser\Node\Expr\FuncCall;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Rules\Rule;
use PHPStan\Rules\RuleErrorBuilder;

/**
 * unserialize() that may create objects of any class.
 *
 * @implements Rule<FuncCall>
 */
final class UnserializeRule implements Rule
{
    private ReflectionProvider $reflectionProvider;

    public function __construct(ReflectionProvider $reflectionProvider)
    {
        $this->reflectionProvider = $reflectionProvider;
    }

    public function getNodeType(): string
    {
        return FuncCall::class;
    }

    public function processNode(Node $node, Scope $scope): array
    {
        $call = Call::from($node, $scope, $this->reflectionProvider);
        if (null === $call || 'unserialize' !== $call->function || $call->isUnpacked()) {
            return [];
        }

        // The usual way to copy an object
        $value = $call->argument(0, 'data');
        $inner = $value instanceof FuncCall ? Call::from($value, $scope, $this->reflectionProvider) : null;
        if (null !== $inner && 'serialize' === $inner->function) {
            return [];
        }

        $data = $call->type(0, 'data');
        if (null !== $data && [] !== $data->getConstantStrings()) {
            return [];
        }
        $options = $call->type(1, 'options');
        if (null !== $options) {
            $classes = Call::option($options, 'allowed_classes');
            // A boolean that is not known may be true
            $mayBeAll = null !== $classes && ($classes->isTrue()->yes() || ($classes->isBoolean()->yes() && !$classes->isFalse()->yes()));
            if (null !== $classes ? !$mayBeAll : !Call::isKnown($options)) {
                return [];
            }
        }

        return [
            RuleErrorBuilder::message('unserialize() may create objects of any class.')
                ->identifier('centinela.unserialize')
                ->tip('Give the option "allowed_classes" with a list or false, or use JSON. CWE-502')
                ->build(),
        ];
    }
}
