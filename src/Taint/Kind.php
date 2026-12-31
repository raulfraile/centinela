<?php

declare(strict_types=1);

namespace Centinela\Taint;

use InvalidArgumentException;

/**
 * The kinds of danger that a value may carry, as bits: a sanitizer removes only its own.
 */
final class Kind
{
    public const SQL = 1;
    public const HTML = 2;
    public const SHELL = 4;
    public const PATH = 8;
    public const INCLUDE = 16;
    public const URL = 32;
    public const REDIRECT = 64;
    public const UNSERIALIZE = 128;
    public const CALLABLE = 256;
    public const EVAL = 512;
    public const LDAP = 1024;
    public const XPATH = 2048;
    public const TEMPLATE = 4096;
    public const ARCHIVE = 8192;
    /** The result of a keyed hash, that has to be compared in constant time */
    public const MAC = 16384;
    /** Escaped text is only safe between quotes */
    public const UNQUOTED_SQL = 32768;

    /** Everything that user input may carry: all but the names of archive entries and the hashes */
    public const INPUT = 8191 | self::UNQUOTED_SQL;

    /** For values that are not known until the functions are linked */
    public const ANY = self::INPUT | self::ARCHIVE | self::MAC;

    private const NAMES = [
        'sql' => self::SQL | self::UNQUOTED_SQL,
        'sqlBetweenQuotes' => self::SQL,
        'html' => self::HTML,
        'shell' => self::SHELL,
        'path' => self::PATH,
        'include' => self::INCLUDE,
        'url' => self::URL,
        'redirect' => self::REDIRECT,
        'unserialize' => self::UNSERIALIZE,
        'callable' => self::CALLABLE,
        'eval' => self::EVAL,
        'ldap' => self::LDAP,
        'xpath' => self::XPATH,
        'template' => self::TEMPLATE,
        'archive' => self::ARCHIVE,
        'mac' => self::MAC,
    ];

    /** Identifier, description, CWE and advice */
    private const DETAILS = [
        self::SQL => ['taint.sql', 'SQL injection', 89, 'Use a prepared statement and pass the value as a parameter.'],
        self::UNQUOTED_SQL => ['taint.sql', 'SQL injection', 89, 'The value is escaped, but it is not between quotes. Use a prepared statement.'],
        self::HTML => ['taint.html', 'cross-site scripting', 79, 'Escape the value with htmlspecialchars().'],
        self::SHELL => ['taint.shell', 'command injection', 78, 'Pass the arguments as an array, or escape each one with escapeshellarg().'],
        self::PATH => ['taint.path', 'path traversal', 22, 'Compare the value with a list of allowed names, or use only its basename().'],
        self::INCLUDE => ['taint.include', 'file inclusion', 98, 'Choose the file from a list of allowed ones.'],
        self::URL => ['taint.url', 'server-side request forgery', 918, 'Compare the host with a list of allowed ones.'],
        self::REDIRECT => ['taint.redirect', 'open redirect', 601, 'Redirect only to known addresses.'],
        self::UNSERIALIZE => ['taint.unserialize', 'object injection', 502, 'Use json_decode() for data that comes from outside.'],
        self::CALLABLE => ['taint.callable', 'callable injection', 470, 'Choose the function from a list of allowed ones.'],
        self::EVAL => ['taint.eval', 'code injection', 95, 'Do not run code that contains input.'],
        self::LDAP => ['taint.ldap', 'LDAP injection', 90, 'Escape the value with ldap_escape().'],
        self::XPATH => ['taint.xpath', 'XPath injection', 643, 'Compare the value with a list of allowed ones.'],
        self::TEMPLATE => ['taint.template', 'template injection', 1336, 'Pass the value as a variable of a fixed template.'],
        self::ARCHIVE => ['archive', 'extraction outside of the directory', 22, 'Reject names with "..", or use only the basename().'],
        self::MAC => ['timing', 'timing attack', 208, 'Use hash_equals(), or password_verify() for passwords.'],
    ];

    /**
     * @param string|list<string> $names
     */
    public static function fromNames($names): int
    {
        $kinds = 0;
        foreach ((array) $names as $name) {
            if ('all' === $name) {
                $kinds |= self::INPUT | self::ARCHIVE;
                continue;
            }
            if (!isset(self::NAMES[$name])) {
                throw new InvalidArgumentException(sprintf('Unknown kind of taint "%s". Known: all, %s.', $name, implode(', ', array_keys(self::NAMES))));
            }
            $kinds |= self::NAMES[$name];
        }

        return $kinds;
    }

    /**
     * @return list<int>
     */
    public static function split(int $kinds): array
    {
        if (0 !== ($kinds & self::SQL)) {
            $kinds &= ~self::UNQUOTED_SQL;
        }

        return array_values(array_filter(array_keys(self::DETAILS), static fn(int $kind): bool => 0 !== ($kinds & $kind)));
    }

    public static function identifier(int $kind): string
    {
        return 'centinela.'.self::DETAILS[$kind][0];
    }

    public static function description(int $kind): string
    {
        return self::DETAILS[$kind][1];
    }

    public static function cwe(int $kind): int
    {
        return self::DETAILS[$kind][2];
    }

    public static function advice(int $kind): string
    {
        return self::DETAILS[$kind][3];
    }
}
