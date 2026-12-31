<?php

declare(strict_types=1);

namespace Centinela\Tests\Rule\Misuse;

use Centinela\Rule\Misuse\CsrfDisabledRule;
use Centinela\Tests\Rule\ExampleTestCase;
use PHPStan\Rules\Rule;

/**
 * @extends ExampleTestCase<CsrfDisabledRule>
 */
final class CsrfDisabledRuleTest extends ExampleTestCase
{
    protected function getRule(): Rule
    {
        return self::getContainer()->getByType(CsrfDisabledRule::class);
    }

    public function testExample(): void
    {
        $this->assertExample(__DIR__.'/../data/misuse/csrf_disabled.php');
    }
}
