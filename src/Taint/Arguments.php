<?php

declare(strict_types=1);

namespace Centinela\Taint;

use PhpParser\Node\Arg;
use PhpParser\Node\Expr\CallLike;

/**
 * The arguments of a call. Some may not be there yet: "f(...)", "f($a, ?)" and "f($a, ...)" only create a closure.
 */
final class Arguments
{
    /**
     * @return list<Arg|null> null for the ones that are not there yet
     */
    public static function all(CallLike $node): array
    {
        $arguments = [];
        foreach ($node->getRawArgs() as $argument) {
            $arguments[] = $argument instanceof Arg ? $argument : null;
        }

        return $arguments;
    }

    /**
     * @return list<Arg>|null null if it is not a call yet
     */
    public static function complete(CallLike $node): ?array
    {
        $arguments = [];
        foreach ($node->getRawArgs() as $argument) {
            if (!$argument instanceof Arg) {
                return null;
            }
            $arguments[] = $argument;
        }

        return $arguments;
    }
}
