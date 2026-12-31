<?php

declare(strict_types=1);

namespace Centinela\Collector;

use PhpParser\Node;
use PHPStan\Analyser\Scope;
use PHPStan\Collectors\Collector;
use PHPStan\Node\InClassNode;

/**
 * Ancestors of each class, to know which methods a call to an interface may run.
 *
 * @implements Collector<InClassNode, array{string, list<string>}>
 */
final class ClassCollector implements Collector
{
    public function getNodeType(): string
    {
        return InClassNode::class;
    }

    public function processNode(Node $node, Scope $scope)
    {
        $class = $node->getClassReflection();
        $ancestors = [];
        foreach ($class->getAncestors() as $ancestor) {
            if ($ancestor->getName() !== $class->getName()) {
                $ancestors[] = $ancestor->getName();
            }
        }

        return [] === $ancestors ? null : [$class->getName(), $ancestors];
    }
}
