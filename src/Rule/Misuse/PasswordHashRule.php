<?php

declare(strict_types=1);

namespace Centinela\Rule\Misuse;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\FuncCall;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Rules\Rule;
use PHPStan\Rules\RuleErrorBuilder;

/**
 * Passwords with fast hash functions, that can be tried by millions.
 *
 * @implements Rule<FuncCall>
 */
final class PasswordHashRule implements Rule
{
    private const FUNCTIONS = ['md5' => [0, 'string'], 'sha1' => [0, 'string'], 'crc32' => [0, 'string'], 'hash' => [1, 'data']];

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
        if (null === $call || !isset(self::FUNCTIONS[$call->function])) {
            return [];
        }

        // To notice that the password has changed, as Symfony recommends
        if ('__serialize' === $scope->getFunctionName()) {
            return [];
        }

        [$position, $name] = self::FUNCTIONS[$call->function];
        $argument = $call->argument($position, $name);
        if (null === $argument || !self::isPassword($argument)) {
            return [];
        }

        return [
            RuleErrorBuilder::message(sprintf('%s() is too fast to protect a password.', $call->function))
                ->identifier('centinela.passwordHash')
                ->tip('Use password_hash() and password_verify(). CWE-916')
                ->build(),
        ];
    }

    private static function isPassword(Expr $node): bool
    {
        if ($node instanceof Expr\BinaryOp\Concat) {
            return self::isPassword($node->left) || self::isPassword($node->right);
        }
        if ($node instanceof Node\Scalar\InterpolatedString) {
            foreach ($node->parts as $part) {
                if ($part instanceof Expr && self::isPassword($part)) {
                    return true;
                }
            }

            return false;
        }

        $name = null;
        if ($node instanceof Expr\Variable) {
            $name = $node->name;
        } elseif ($node instanceof Expr\ArrayDimFetch && $node->dim instanceof Node\Scalar\String_) {
            $name = $node->dim->value;
        } elseif (($node instanceof Expr\PropertyFetch || $node instanceof Expr\MethodCall) && $node->name instanceof Node\Identifier) {
            $name = $node->name->name;
        }

        return is_string($name) && 1 === preg_match('/(?:password|passwd|passphrase|pwd)$/i', $name);
    }
}
