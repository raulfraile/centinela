<?php

declare(strict_types=1);

namespace Centinela\Rule\Misuse;

use PhpParser\Node;
use PhpParser\Node\Expr\CallLike;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Rules\Rule;
use PHPStan\Rules\RuleErrorBuilder;

/**
 * XML parsers that load the files that a document asks for.
 *
 * @implements Rule<CallLike>
 */
final class XxeRule implements Rule
{
    private const FLAGS = [2 => 'LIBXML_NOENT', 4 => 'LIBXML_DTDLOAD', 8 => 'LIBXML_DTDATTR'];
    private const NO_XXE = 1 << 23; // LIBXML_NO_XXE, from PHP 8.4

    private ReflectionProvider $reflectionProvider;

    public function __construct(ReflectionProvider $reflectionProvider)
    {
        $this->reflectionProvider = $reflectionProvider;
    }

    public function getNodeType(): string
    {
        return CallLike::class;
    }

    public function processNode(Node $node, Scope $scope): array
    {
        $call = Call::from($node, $scope, $this->reflectionProvider);
        if (null === $call) {
            return [];
        }

        $flags = null;
        if ('simplexml_load_string' === $call->function || 'simplexml_load_file' === $call->function) {
            $flags = $call->type(2, 'options');
        } elseif (('loadxml' === $call->method || 'load' === $call->method) && $call->isMethodOf('DOMDocument')) {
            $flags = $call->type(1, 'options');
        } elseif (('xml' === $call->method || 'open' === $call->method) && $call->isMethodOf('XMLReader')) {
            $flags = $call->type(2, 'flags');
        } elseif ('__construct' === $call->method && $call->isMethodOf('SimpleXMLElement')) {
            $flags = $call->type(1, 'options');
        }

        $errors = [];
        foreach (null !== $flags ? $flags->getConstantScalarValues() : [] as $value) {
            if (!is_int($value) || 0 !== ($value & self::NO_XXE)) {
                continue;
            }
            foreach (self::FLAGS as $flag => $name) {
                if (0 !== ($value & $flag)) {
                    $errors[$name] = RuleErrorBuilder::message(sprintf('With %s, an XML document can read files of the server.', $name))
                        ->identifier('centinela.xxe')
                        ->tip('Remove the flag, or add LIBXML_NO_XXE from PHP 8.4. CWE-611')
                        ->build();
                }
            }
        }

        return array_values($errors);
    }
}
