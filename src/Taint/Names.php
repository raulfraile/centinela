<?php

declare(strict_types=1);

namespace Centinela\Taint;

/**
 * Names that tell what a value is, such as "password" or "apiKey", and the annotations that say it.
 */
final class Names
{
    private const SECRET = '/(?:password|passwd|passphrase|pwd|secret|token|api_?key|private_?key|authorization|auth_pw|cvv|cvc)$/i';
    /** Tokens that do not give access to anything */
    private const HARMLESS = '/(?:csrf|xsrf|push|device|page|next|previous|continuation|sync)_?\w*token$/i';
    private const RANDOM = '/(?:password|passphrase|secret|token|nonce|otp|salt|api_?key|private_?key)$/i';

    /**
     * Whether a field with this name has something that must not be seen.
     */
    public static function isSecret(string $name): bool
    {
        return 1 === preg_match(self::SECRET, $name) && 0 === preg_match(self::HARMLESS, $name);
    }

    /**
     * Whether nobody should be able to guess what has this name.
     */
    public static function isUnpredictable(string $name): bool
    {
        return 1 === preg_match(self::RANDOM, $name);
    }

    /**
     * Kinds that a comment declares with "@centinela-secret" or "@centinela-private".
     *
     * @param string|null $parameter name of a parameter, for the comment of its function: "@centinela-private $weight"
     */
    public static function annotated(?string $comment, ?string $parameter = null): int
    {
        if (null === $comment || false === strpos($comment, '@centinela-')) {
            return 0;
        }

        $end = null === $parameter ? '(?!\s+\$)' : '\s+\$'.preg_quote($parameter, '/').'\b';
        preg_match_all('/@centinela-(secret|private)\b'.$end.'/', $comment, $matches);

        return [] === $matches[1] ? 0 : Kind::fromNames($matches[1]);
    }
}
