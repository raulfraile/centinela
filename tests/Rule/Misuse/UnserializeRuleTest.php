<?php

declare(strict_types=1);

namespace Centinela\Tests\Rule\Misuse;

use Centinela\Rule\Misuse\UnserializeRule;
use Centinela\Tests\Rule\ExampleTestCase;
use PHPStan\Rules\Rule;

/**
 * @extends ExampleTestCase<UnserializeRule>
 */
final class UnserializeRuleTest extends ExampleTestCase
{
    protected function getRule(): Rule
    {
        return self::getContainer()->getByType(UnserializeRule::class);
    }

    public function testExample(): void
    {
        $this->assertExample(__DIR__.'/../data/misuse/unserialize.php');
    }
}
