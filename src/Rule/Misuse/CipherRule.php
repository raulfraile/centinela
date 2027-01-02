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
 * Encryption with weak ciphers, or always with the same initialization vector.
 *
 * @implements Rule<FuncCall>
 */
final class CipherRule implements Rule
{
    /** Position and name of the argument that must be different each time */
    private const NONCES = [
        'openssl_encrypt' => [4, 'iv'],
        'sodium_crypto_secretbox' => [1, 'nonce'],
        'sodium_crypto_box' => [1, 'nonce'],
        'sodium_crypto_aead_xchacha20poly1305_ietf_encrypt' => [2, 'nonce'],
        'sodium_crypto_aead_chacha20poly1305_ietf_encrypt' => [2, 'nonce'],
        'sodium_crypto_aead_aes256gcm_encrypt' => [2, 'nonce'],
    ];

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
        if (null === $call || $call->isUnpacked()) {
            return [];
        }

        $errors = [];
        $ecb = false;
        if ('openssl_encrypt' === $call->function || 'openssl_decrypt' === $call->function) {
            $cipher = $call->type(1, 'cipher_algo');
            $names = null !== $cipher ? $cipher->getConstantStrings() : [];
            // ECB has no vector, but another of the possible ciphers may have it
            $ecb = [] !== $names;
            foreach ($names as $name) {
                $name = $name->getValue();
                $ecb = $ecb && 1 === preg_match('/-ecb$/i', $name);
                if (1 === preg_match('/-ecb$|^(?:des|rc2|rc4|bf|blowfish|cast5?|idea|seed)(?:-|$)/i', $name)) {
                    $errors[] = RuleErrorBuilder::message(sprintf('The cipher "%s" is weak.', $name))
                        ->identifier('centinela.weakCipher')
                        ->tip('Use "aes-256-gcm", or sodium_crypto_secretbox(). CWE-327')
                        ->build();
                }
            }
        }

        if (isset(self::NONCES[$call->function]) && !$ecb) {
            [$position, $name] = self::NONCES[$call->function];
            $nonce = $call->type($position, $name);
            if (null === $nonce || [] !== $nonce->getConstantStrings()) {
                $errors[] = RuleErrorBuilder::message(sprintf('The initialization vector of %s() is always the same.', $call->function))
                    ->identifier('centinela.staticIv')
                    ->tip('Create it with random_bytes() each time, and store it with the text. CWE-329')
                    ->build();
            }
        }

        return $errors;
    }
}
