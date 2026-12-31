<?php

declare(strict_types=1);

namespace Centinela\Tests\Rule;

use Centinela\Collector\ClassCollector;
use Centinela\Collector\SummaryCollector;
use Centinela\Rule\TaintRule;
use PHPStan\Rules\Rule;
use PHPStan\Testing\RuleTestCase;

/**
 * Each line of the examples with a comment "// error: sql" must give that error, and no other line may give any.
 *
 * @extends RuleTestCase<TaintRule>
 */
final class TaintRuleTest extends RuleTestCase
{
    protected function getRule(): Rule
    {
        return new TaintRule();
    }

    protected function getCollectors(): array
    {
        return [
            self::getContainer()->getByType(SummaryCollector::class),
            self::getContainer()->getByType(ClassCollector::class),
        ];
    }

    public static function getAdditionalConfigFiles(): array
    {
        return [__DIR__.'/../../extension.neon'];
    }

    /**
     * @dataProvider provideExamples
     */
    public function testExample(string $file): void
    {
        // PHPStan only finds the functions and classes of an example if they exist
        if (false !== strpos((string) file_get_contents($file), "\nnamespace ")) {
            require_once $file;
        }

        $expected = [];
        foreach ((array) file($file) as $index => $line) {
            if (1 === preg_match('~// error: (.+)$~', trim((string) $line), $match)) {
                foreach (explode(', ', $match[1]) as $kind) {
                    $expected[] = ($index + 1).': '.$kind;
                }
            }
        }

        $actual = [];
        foreach ($this->gatherAnalyserErrors([$file]) as $error) {
            $identifier = (string) $error->getIdentifier();
            self::assertStringStartsWith('centinela.', $identifier, $error->getMessage());
            $actual[] = $error->getLine().': '.str_replace(['centinela.taint.', 'centinela.'], '', $identifier);
        }

        sort($expected);
        sort($actual);
        self::assertSame($expected, $actual);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideExamples(): iterable
    {
        foreach ((array) glob(__DIR__.'/data/taint/*.php') as $file) {
            yield basename((string) $file, '.php') => [(string) $file];
        }
    }
}
