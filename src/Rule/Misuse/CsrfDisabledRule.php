<?php

declare(strict_types=1);

namespace Centinela\Rule\Misuse;

use PhpParser\Node;
use PhpParser\Node\Expr\CallLike;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Rules\Rule;
use PHPStan\Rules\RuleErrorBuilder;

/**
 * Symfony forms that other sites can send.
 *
 * @implements Rule<CallLike>
 */
final class CsrfDisabledRule implements Rule
{
    private const RESOLVER = 'Symfony\Component\OptionsResolver\OptionsResolver';
    private const FACTORY = 'Symfony\Component\Form\FormFactoryInterface';
    private const CONTROLLER = 'Symfony\Bundle\FrameworkBundle\Controller\AbstractController';

    private ReflectionProvider $reflectionProvider;

    public function __construct(ReflectionProvider $reflectionProvider)
    {
        $this->reflectionProvider = $reflectionProvider;
    }

    public function getNodeType(): string
    {
        return CallLike::class;
    }

    public function processNode(Node $node, Scope $scope): array
    {
        $call = Call::from($node, $scope, $this->reflectionProvider);
        if (null === $call) {
            return [];
        }

        $options = null;
        $value = null;
        if ('setdefaults' === $call->method && $call->isMethodOf(self::RESOLVER)) {
            $options = $call->type(0, 'defaults');
        } elseif ('setdefault' === $call->method && $call->isMethodOf(self::RESOLVER)) {
            $name = $call->type(0, 'option');
            if (null !== $name && ['csrf_protection'] === $name->getConstantScalarValues()) {
                $value = $call->type(1, 'value');
            }
        } elseif (('create' === $call->method || 'createbuilder' === $call->method) && $call->isMethodOf(self::FACTORY)) {
            $options = $call->type(2, 'options');
        } elseif (('createnamed' === $call->method || 'createnamedbuilder' === $call->method) && $call->isMethodOf(self::FACTORY)) {
            $options = $call->type(3, 'options');
        } elseif ('createform' === $call->method && $call->isMethodOf(self::CONTROLLER)) {
            $options = $call->type(2, 'options');
        } elseif ('createformbuilder' === $call->method && $call->isMethodOf(self::CONTROLLER)) {
            $options = $call->type(1, 'options');
        }

        // A search form with GET changes nothing
        $method = Call::option($options, 'method');
        $methods = null !== $method ? $method->getConstantScalarValues() : [];
        if (1 === count($methods) && is_string($methods[0]) && 'get' === strtolower($methods[0])) {
            return [];
        }

        $value ??= Call::option($options, 'csrf_protection');
        if (null === $value || !$value->isFalse()->yes()) {
            return [];
        }

        return [
            RuleErrorBuilder::message('The form does not have protection against requests from other sites (CSRF).')
                ->identifier('centinela.csrfDisabled')
                ->tip('Remove "csrf_protection". An API without cookies does not need it. CWE-352')
                ->build(),
        ];
    }
}
