<?php

declare(strict_types=1);

namespace Centinela\Tests\Rule\Misuse;

use Centinela\Rule\Misuse\PasswordHashRule;
use Centinela\Tests\Rule\ExampleTestCase;
use PHPStan\Rules\Rule;

/**
 * @extends ExampleTestCase<PasswordHashRule>
 */
final class PasswordHashRuleTest extends ExampleTestCase
{
    protected function getRule(): Rule
    {
        return self::getContainer()->getByType(PasswordHashRule::class);
    }

    public function testExample(): void
    {
        $this->assertExample(__DIR__.'/../data/misuse/password_hash.php');
    }
}
