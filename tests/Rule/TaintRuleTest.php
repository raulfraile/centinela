<?php

declare(strict_types=1);

namespace Centinela\Tests\Rule;

use Centinela\Collector\ClassCollector;
use Centinela\Collector\SummaryCollector;
use Centinela\Rule\TaintRule;
use PHPStan\Rules\Rule;

/**
 * @extends ExampleTestCase<TaintRule>
 */
final class TaintRuleTest extends ExampleTestCase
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

    /**
     * @dataProvider provideExamples
     */
    public function testExample(string $file): void
    {
        $this->assertExample($file, 'centinela.taint.');
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function provideExamples(): iterable
    {
        foreach ((array) glob(__DIR__.'/data/taint/*.php') as $file) {
            if (1 === preg_match('/_php(\d+)\.php$/', (string) $file, $match) && PHP_VERSION_ID < 100 * (int) $match[1]) {
                continue;
            }
            yield basename((string) $file, '.php') => [(string) $file];
        }
    }
}
