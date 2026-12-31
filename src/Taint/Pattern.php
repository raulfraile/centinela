<?php

declare(strict_types=1);

namespace Centinela\Taint;

/**
 * What a regular expression lets through.
 */
final class Pattern
{
    private const ELEMENT = '(?:\\\\[dw]|\\\\[.-]|\[(?:[a-zA-Z0-9_.-]|\\\\[dw.-])+\]|[a-zA-Z0-9_|-])';

    /**
     * Kinds of danger that fit in a text that matches a whole pattern, such as "[a-z0-9-]+".
     */
    public static function allowed(string $pattern): int
    {
        if (1 !== preg_match('/^'.self::ELEMENT.'(?:'.self::ELEMENT.'|[+*?]|\{[\d,]+\})*$/', $pattern)) {
            return Kind::INPUT;
        }

        // With dots it can be a host, but without slashes it cannot leave a directory
        return false !== strpos($pattern, '.') ? Kind::URL : 0;
    }

    /**
     * Kinds of danger that fit in each group of an expression with delimiters.
     *
     * @return array<int|string, int> by number and by name
     */
    public static function groups(string $expression): array
    {
        $groups = [];
        $open = [];
        $number = 0;
        $length = strlen($expression);
        $inClass = false;
        for ($i = 0; $i < $length; ++$i) {
            $character = $expression[$i];
            if ('\\' === $character) {
                ++$i;
            } elseif ($inClass) {
                $inClass = ']' !== $character;
            } elseif ('[' === $character) {
                $inClass = true;
            } elseif ('(' === $character) {
                if (1 === preg_match('/\G\(\?(?:P?<([a-zA-Z_]\w*)>|\'([a-zA-Z_]\w*)\')/', $expression, $match, 0, $i)) {
                    $open[] = [++$number, '' !== $match[1] ? $match[1] : (string) end($match), $i + strlen($match[0])];
                } elseif ('?' === ($expression[$i + 1] ?? '') || '*' === ($expression[$i + 1] ?? '')) {
                    if ('|' === ($expression[$i + 2] ?? '')) {
                        return []; // the numbers of the groups are repeated
                    }
                    $open[] = [null, null, $i];
                } else {
                    $open[] = [++$number, null, $i + 1];
                }
            } elseif (')' === $character) {
                $group = array_pop($open);
                if (null === $group) {
                    return [];
                }
                [$index, $name, $start] = $group;
                if (null !== $index) {
                    $groups[$index] = self::allowed(substr($expression, $start, $i - $start));
                    if (null !== $name) {
                        $groups[$name] = $groups[$index];
                    }
                }
            }
        }

        return $groups;
    }
}
