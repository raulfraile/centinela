<?php

declare(strict_types=1);

namespace Centinela\Rule\Misuse;

use PhpParser\Node;
use PhpParser\Node\Expr\CallLike;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Rules\Rule;
use PHPStan\Rules\RuleErrorBuilder;
use PHPStan\Type\Type;

/**
 * Cookies without their protections.
 *
 * @implements Rule<CallLike>
 */
final class CookieRule implements Rule
{
    private const COOKIE = 'Symfony\Component\HttpFoundation\Cookie';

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
        if (null === $call || $call->isUnpacked()) {
            return [];
        }

        $missing = [];
        if ('setcookie' === $call->function || 'setrawcookie' === $call->function) {
            $missing = self::isDeleted($call) ? [] : self::cookie($call);
        } elseif ('__construct' === $call->method || 'create' === $call->method) {
            if ($call->isMethodOf(self::COOKIE)) {
                // Without a value, Symfony uses HttpOnly and Lax, and Secure if the page has it
                $missing = self::disabled($call->type(5, 'secure'), $call->type(6, 'httpOnly'));
            }
        } elseif ('withsecure' === $call->method && $call->isMethodOf(self::COOKIE)) {
            $missing = self::disabled($call->type(0, 'secure'), null);
        } elseif ('withhttponly' === $call->method && $call->isMethodOf(self::COOKIE)) {
            $missing = self::disabled(null, $call->type(0, 'httpOnly'));
        }

        if ([] === $missing) {
            return [];
        }

        return [
            RuleErrorBuilder::message(sprintf('The cookie does not have %s.', implode(', ', $missing)))
                ->identifier('centinela.cookie')
                ->tip('Secure sends it only with HTTPS, HttpOnly hides it from JavaScript, and SameSite does not send it from other sites. CWE-614, CWE-1004, CWE-1275')
                ->build(),
        ];
    }

    /**
     * @return list<string>
     */
    private static function cookie(Call $call): array
    {
        $options = $call->type(2, 'expires_or_options');
        if (null !== $options && $options->isArray()->yes()) {
            if (!Call::isKnown($options)) {
                return [];
            }
            $secure = Call::option($options, 'secure');
            $httpOnly = Call::option($options, 'httponly');
            // An empty value disables it
            $value = Call::option($options, 'samesite');
            $sameSite = null !== $value && !Call::isOff($value);
        } else {
            $secure = $call->type(5, 'secure');
            $httpOnly = $call->type(6, 'httponly');
            $sameSite = false;
        }

        $missing = [];
        if (null === $secure || $secure->isFalse()->yes()) {
            $missing[] = 'Secure';
        }
        if (null === $httpOnly || $httpOnly->isFalse()->yes()) {
            $missing[] = 'HttpOnly';
        }
        if (!$sameSite) {
            $missing[] = 'SameSite';
        }

        return $missing;
    }

    /**
     * An empty value deletes the cookie.
     */
    private static function isDeleted(Call $call): bool
    {
        $value = $call->type(1, 'value');

        return null === $value || Call::isOff($value);
    }

    /**
     * @return list<string>
     */
    private static function disabled(?Type $secure, ?Type $httpOnly): array
    {
        $missing = [];
        if (null !== $secure && $secure->isFalse()->yes()) {
            $missing[] = 'Secure';
        }
        if (null !== $httpOnly && $httpOnly->isFalse()->yes()) {
            $missing[] = 'HttpOnly';
        }

        return $missing;
    }
}
