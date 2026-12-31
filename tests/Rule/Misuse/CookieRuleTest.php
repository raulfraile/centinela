<?php

declare(strict_types=1);

namespace Centinela\Tests\Rule\Misuse;

use Centinela\Rule\Misuse\CookieRule;
use Centinela\Tests\Rule\ExampleTestCase;
use PHPStan\Rules\Rule;

/**
 * @extends ExampleTestCase<CookieRule>
 */
final class CookieRuleTest extends ExampleTestCase
{
    protected function getRule(): Rule
    {
        return self::getContainer()->getByType(CookieRule::class);
    }

    public function testExample(): void
    {
        $this->assertExample(__DIR__.'/../data/misuse/cookie.php');
    }
}
