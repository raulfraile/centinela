<?php

declare(strict_types=1);

namespace Centinela\Rule\Misuse;

use PhpParser\Node;
use PhpParser\Node\Expr\CallLike;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Rules\IdentifierRuleError;
use PHPStan\Rules\Rule;
use PHPStan\Rules\RuleErrorBuilder;
use PHPStan\Type\Constant\ConstantIntegerType;
use PHPStan\Type\Type;

/**
 * Connections that accept the certificate of anybody.
 *
 * @implements Rule<CallLike>
 */
final class TlsVerificationRule implements Rule
{
    private const VERIFY_PEER = 64; // CURLOPT_SSL_VERIFYPEER
    private const VERIFY_HOST = 81; // CURLOPT_SSL_VERIFYHOST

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

        if ('curl_setopt' === $call->function) {
            $option = $call->type(1, 'option');
            $value = $call->type(2, 'value');

            return null !== $option && null !== $value ? $this->curl($option, $value) : [];
        }
        if ('curl_setopt_array' === $call->function) {
            $errors = [];
            $options = $call->type(1, 'options');
            foreach ([self::VERIFY_PEER, self::VERIFY_HOST] as $name) {
                $key = new ConstantIntegerType($name);
                if (null !== $options && $options->isArray()->yes() && $options->hasOffsetValueType($key)->yes()) {
                    $errors = array_merge($errors, $this->curl($key, $options->getOffsetValueType($key)));
                }
            }

            return $errors;
        }

        $options = null;
        if ('stream_context_create' === $call->function || 'stream_context_set_default' === $call->function) {
            $options = Call::option($call->type(0, 'options'), 'ssl');
        } elseif ('request' === $call->method && $call->isMethodOf('Symfony\Contracts\HttpClient\HttpClientInterface')) {
            $options = $call->type(2, 'options');
        } elseif ('withoptions' === $call->method && $call->isMethodOf('Symfony\Contracts\HttpClient\HttpClientInterface')) {
            $options = $call->type(0, 'options');
        } elseif ('create' === $call->method && $call->isMethodOf('Symfony\Component\HttpClient\HttpClient')) {
            $options = $call->type(0, 'defaultOptions');
        } elseif ('__construct' === $call->method && ($call->isMethodOf('Symfony\Component\HttpClient\CurlHttpClient') || $call->isMethodOf('Symfony\Component\HttpClient\NativeHttpClient'))) {
            $options = $call->type(0, 'defaultOptions');
        }

        $errors = [];
        foreach (['verify_peer', 'verify_peer_name', 'verify_host'] as $name) {
            $value = Call::option($options, $name);
            if (null !== $value && Call::isOff($value)) {
                $errors[] = $this->error($name);
            }
        }
        $value = Call::option($options, 'allow_self_signed');
        if (null !== $value && $value->toBoolean()->isTrue()->yes()) {
            $errors[] = $this->error('allow_self_signed');
        }

        return $errors;
    }

    /**
     * @return list<IdentifierRuleError>
     */
    private function curl(Type $option, Type $value): array
    {
        $options = $option->getConstantScalarValues();
        if ([self::VERIFY_PEER] === $options && Call::isOff($value)) {
            return [$this->error('CURLOPT_SSL_VERIFYPEER')];
        }
        // The right value is 2: 1 only checked that there was a name
        if ([self::VERIFY_HOST] === $options && (Call::isOff($value) || [1] === $value->getConstantScalarValues() || $value->isTrue()->yes())) {
            return [$this->error('CURLOPT_SSL_VERIFYHOST')];
        }

        return [];
    }

    private function error(string $option): IdentifierRuleError
    {
        return RuleErrorBuilder::message(sprintf('The certificate of the server is not verified, because of the value of %s.', $option))
            ->identifier('centinela.tlsVerification')
            ->tip('Remove the option. For a private authority, give its certificate with "cafile" or CURLOPT_CAINFO. CWE-295')
            ->build();
    }
}
