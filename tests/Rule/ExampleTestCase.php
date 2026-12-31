<?php

declare(strict_types=1);

namespace Centinela\Tests\Rule;

use PHPStan\Rules\Rule;
use PHPStan\Testing\RuleTestCase;

/**
 * Each line of the examples with a comment such as "// error: taint.sql" must give that error, and no other line may
 * give any.
 *
 * @template TRule of Rule
 *
 * @extends RuleTestCase<TRule>
 */
abstract class ExampleTestCase extends RuleTestCase
{
    public static function getAdditionalConfigFiles(): array
    {
        return [__DIR__.'/../../extension.neon', __DIR__.'/data/project.neon'];
    }

    protected function assertExample(string $file, string $prefix = 'centinela.'): void
    {
        $code = (string) file_get_contents($file);
        // PHPStan only finds the functions and classes of an example if they exist
        if (false !== strpos($code, "\nnamespace ")) {
            require_once $file;
        }

        $expected = [];
        foreach (explode("\n", $code) as $index => $line) {
            if (1 === preg_match('~// error: (.+)$~', trim($line), $match)) {
                foreach (explode(', ', $match[1]) as $identifier) {
                    $expected[] = ($index + 1).': '.$identifier;
                }
            }
        }

        $actual = [];
        foreach ($this->gatherAnalyserErrors([$file]) as $error) {
            $identifier = (string) $error->getIdentifier();
            self::assertStringStartsWith('centinela.', $identifier, $error->getMessage());
            $actual[] = $error->getLine().': '.str_replace([$prefix, 'centinela.'], '', $identifier);
        }

        sort($expected);
        sort($actual);
        self::assertSame($expected, $actual);
    }
}
