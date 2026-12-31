<?php

declare(strict_types=1);

namespace Centinela\Tests\Rule\Misuse;

use Centinela\Rule\Misuse\XmlPropertyRule;
use Centinela\Tests\Rule\ExampleTestCase;
use PHPStan\Rules\Rule;

/**
 * @extends ExampleTestCase<XmlPropertyRule>
 */
final class XmlPropertyRuleTest extends ExampleTestCase
{
    protected function getRule(): Rule
    {
        return self::getContainer()->getByType(XmlPropertyRule::class);
    }

    public function testExample(): void
    {
        $this->assertExample(__DIR__.'/../data/misuse/xml_property.php');
    }
}
