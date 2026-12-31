<?php

declare(strict_types=1);

namespace Centinela\Rule;

use Centinela\Collector\ClassCollector;
use Centinela\Collector\SummaryCollector;
use Centinela\Taint\Finding;
use Centinela\Taint\Kind;
use Centinela\Taint\Linker;
use Centinela\Taint\Summary;
use PhpParser\Node;
use PHPStan\Analyser\Scope;
use PHPStan\Node\CollectedDataNode;
use PHPStan\Rules\IdentifierRuleError;
use PHPStan\Rules\Rule;
use PHPStan\Rules\RuleErrorBuilder;

/**
 * Reports the user input that reaches dangerous places, the secrets that can be seen and the tokens that can be guessed.
 *
 * @implements Rule<CollectedDataNode>
 */
final class TaintRule implements Rule
{
    /** Kinds that are reported */
    private int $kinds;

    public function __construct(bool $taint = true, bool $leak = true, bool $leakUrl = true, bool $weakRandom = true)
    {
        $this->kinds = ($taint ? Kind::CONTENT : 0) | ($leak ? Kind::PRIVATE & ~Kind::ADDRESS : 0) | ($leakUrl ? Kind::ADDRESS : 0) | ($weakRandom ? Kind::WEAK_RANDOM : 0);
    }

    public function getNodeType(): string
    {
        return CollectedDataNode::class;
    }

    public function processNode(Node $node, Scope $scope): array
    {
        if (0 === $this->kinds) {
            return [];
        }
        $summaries = [];
        foreach ($node->get(SummaryCollector::class) as $items) {
            foreach ($items as $data) {
                $summary = Summary::fromArray($data);
                if (0 === strpos($summary->function, Summary::FILE)) {
                    // Only the last one is complete
                    $summaries[$summary->function] = $summary;
                } else {
                    $summaries[] = $summary;
                }
            }
        }
        $ancestors = [];
        foreach ($node->get(ClassCollector::class) as $items) {
            foreach ($items as [$class, $names]) {
                $ancestors[$class] = $names;
            }
        }

        /** @var array<string, non-empty-list<Finding>> $places */
        $places = [];
        foreach ((new Linker($summaries, $ancestors))->link() as $finding) {
            if (0 === ($finding->kind & $this->kinds)) {
                continue;
            }
            $places[implode(':', $finding->place())][] = $finding;
        }

        $errors = [];
        foreach ($places as $findings) {
            $errors[] = $this->error($findings);
        }

        return $errors;
    }

    /**
     * @param non-empty-list<Finding> $findings the same place with different input
     */
    private function error(array $findings): IdentifierRuleError
    {
        $finding = $findings[0];
        $kind = $finding->kind;
        $message = Kind::MAC === $kind
            ? sprintf('Possible %s: the result of %s is compared with %s.', Kind::description($kind), $finding->source, $finding->sink)
            : sprintf('Possible %s: %s reaches %s.', Kind::description($kind), $finding->source, $finding->sink);

        $path = [];
        foreach ($finding->steps as [$file, $line, $label]) {
            $path[] = '' === $file ? $label : sprintf('%s (%s:%d)', $label, basename($file), $line);
        }
        $path[] = sprintf('%s (%s:%d)', $finding->sink, basename($finding->file), $finding->line);

        $builder = RuleErrorBuilder::message($message)
            ->identifier(Kind::identifier($kind))
            ->file($finding->file)
            ->line($finding->line)
            ->addTip('Path: '.implode(' → ', $path));

        $others = count(array_unique(array_map(static fn(Finding $other): string => $other->source, $findings))) - 1;
        if ($others > 0) {
            $builder->addTip(sprintf('%d more %s here.', $others, 1 === $others ? 'input arrives' : 'inputs arrive'));
        }

        return $builder->addTip(sprintf('%s CWE-%d', Kind::advice($kind), Kind::cwe($kind)))->build();
    }
}
