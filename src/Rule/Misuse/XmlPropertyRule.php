<?php

declare(strict_types=1);

namespace Centinela\Rule\Misuse;

use PhpParser\Node;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\PropertyFetch;
use PHPStan\Analyser\Scope;
use PHPStan\Rules\Rule;
use PHPStan\Rules\RuleErrorBuilder;
use PHPStan\Type\ObjectType;

/**
 * Properties of DOMDocument with the same effect as the flags of XxeRule.
 *
 * @implements Rule<Assign>
 */
final class XmlPropertyRule implements Rule
{
    public function getNodeType(): string
    {
        return Assign::class;
    }

    public function processNode(Node $node, Scope $scope): array
    {
        $target = $node->var;
        if (!$target instanceof PropertyFetch || !$target->name instanceof Node\Identifier
            || !in_array($target->name->name, ['resolveExternals', 'substituteEntities'], true)
            || !$scope->getType($node->expr)->isTrue()->yes()
            || !(new ObjectType('DOMDocument'))->isSuperTypeOf($scope->getType($target->var))->yes()) {
            return [];
        }

        return [
            RuleErrorBuilder::message(sprintf('With DOMDocument::$%s, an XML document can read files of the server.', $target->name->name))
                ->identifier('centinela.xxe')
                ->tip('Leave the property as false. CWE-611')
                ->build(),
        ];
    }
}
