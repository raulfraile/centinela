<?php

declare(strict_types=1);

namespace Centinela\Parser;

use PhpParser\Node;
use PhpParser\Node\Stmt\Nop;
use PhpParser\NodeVisitorAbstract;

/**
 * Adds an empty statement at the end of each file, as PHPStan does not tell when the code outside of functions ends.
 */
final class EndOfFileVisitor extends NodeVisitorAbstract
{
    public const ATTRIBUTE = 'centinelaEndOfFile';

    /**
     * @param array<Node> $nodes
     *
     * @return array<Node>|null
     */
    public function afterTraverse(array $nodes): ?array
    {
        $last = end($nodes);
        if (false === $last) {
            return null;
        }

        $nodes[] = new Nop([
            self::ATTRIBUTE => true,
            'startLine' => $last->getEndLine(),
            'endLine' => $last->getEndLine(),
            'startTokenPos' => $last->getEndTokenPos(),
            'endTokenPos' => $last->getEndTokenPos(),
            'startFilePos' => $last->getEndFilePos(),
            'endFilePos' => $last->getEndFilePos(),
        ]);

        return $nodes;
    }
}
