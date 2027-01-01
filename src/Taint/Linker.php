<?php

declare(strict_types=1);

namespace Centinela\Taint;

/**
 * Joins the summaries of all the functions, to follow the input from one to another.
 *
 * Each call uses the summary of the function with its own arguments, so callers do not affect each other.
 *
 * @phpstan-type Reach array{file: string, line: int, label: string, origin: Origin}
 */
final class Linker
{
    private const MAX_ROUNDS = 8;
    /** Times that a function may be computed again, as a limit for strange recursions */
    private const MAX_VISITS = 50;
    /** Next to the kinds: input arrives, and any of its fields may be read */
    private const ANY_FIELD = 1 << 30;
    /** Next to the kinds: input arrives, and a field with the name of a secret is read */
    private const SECRET_FIELD = 1 << 29;

    /** @var array<string, Summary> */
    private array $summaries = [];
    /** @var array<string, list<string>> summaries of each function: a function may be declared twice */
    private array $functions = [];
    /** @var array<string, list<string>> classes that extend or implement each one, in lower case */
    private array $descendants = [];
    /** @var array<string, list<string>> */
    private array $targets = [];

    /** @var array<string, array<array-key, Taint>> results of each function, that depend only on its parameters */
    private array $results = [];
    /** @var array<string, array<string, Reach>> dangerous places that each parameter reaches */
    private array $reaches = [];
    /** @var array<string, array<string, Taint>> what each function writes in the properties */
    private array $writes = [];
    /** @var array<string, array<string, Taint>> result of each call, by function */
    private array $calls = [];

    /** @var array<string, Finding> */
    private array $findings = [];
    /** @var array<string, Reach> dangerous places that properties reach */
    private array $propertyReaches = [];

    /**
     * @param iterable<Summary>           $summaries
     * @param array<string, list<string>> $ancestors ancestors of each class
     */
    public function __construct(iterable $summaries, array $ancestors)
    {
        foreach ($summaries as $summary) {
            $id = $summary->function;
            for ($i = 2; isset($this->summaries[$id]); ++$i) {
                $id = $summary->function.'#'.$i;
            }
            $this->summaries[$id] = $summary;
            $this->functions[$summary->function][] = $id;
        }
        ksort($this->summaries);

        ksort($ancestors);
        foreach ($ancestors as $class => $names) {
            foreach ($names as $name) {
                $this->descendants[strtolower($name)][] = strtolower($class);
            }
        }
    }

    /**
     * @return list<Finding>
     */
    public function link(): array
    {
        $callers = [];
        foreach ($this->summaries as $id => $summary) {
            foreach ($summary->calls as $call) {
                foreach ($this->targets($call['callees']) as $target) {
                    $callers[$target][$id] = true;
                }
            }
        }

        $queue = $this->order();
        $visits = [];
        while ([] !== $queue) {
            $id = (string) array_key_first($queue);
            unset($queue[$id]);
            $visits[$id] = ($visits[$id] ?? 0) + 1;
            if ($visits[$id] <= self::MAX_VISITS && $this->compute($id)) {
                foreach ($callers[$id] ?? [] as $caller => $unused) {
                    $queue[$caller] = true;
                }
            }
        }

        $this->followProperties();

        $findings = array_values($this->findings);
        usort($findings, static fn(Finding $a, Finding $b): int => [$a->place(), count($a->steps), $a->source, $a->steps] <=> [$b->place(), count($b->steps), $b->source, $b->steps]);

        return $findings;
    }

    /**
     * All the functions, with the ones that are called before their callers, so that most are computed once.
     *
     * @return array<string, true>
     */
    private function order(): array
    {
        $order = [];
        $open = [];
        foreach (array_keys($this->summaries) as $first) {
            $stack = [(string) $first];
            while ([] !== $stack) {
                $id = $stack[count($stack) - 1];
                if (isset($order[$id]) || isset($open[$id])) {
                    array_pop($stack);
                    $order[$id] = true;
                    continue;
                }
                $open[$id] = true;
                foreach ($this->summaries[$id]->calls as $call) {
                    foreach ($this->targets($call['callees']) as $target) {
                        if (!isset($open[$target])) {
                            $stack[] = $target;
                        }
                    }
                }
            }
        }

        return $order;
    }

    /**
     * Whether the arguments of some call are the results of others.
     */
    private static function isNested(Summary $summary): bool
    {
        foreach ($summary->calls as $call) {
            foreach ($call['arguments'] as $taint) {
                foreach ($taint->origins() as $origin) {
                    if (Origin::CALL === $origin->type) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Computes a function again. Returns whether something changed for its callers.
     */
    private function compute(string $id): bool
    {
        $summary = $this->summaries[$id];
        $before = $this->signature($id);

        $rounds = self::isNested($summary) ? self::MAX_ROUNDS : 1;
        for ($round = 0; $round < $rounds; ++$round) {
            $changed = false;
            foreach ($summary->calls as $call => $data) {
                $arguments = null;
                foreach ($this->targets($data['callees']) as $target) {
                    foreach ($this->results[$target] ?? [] as $slot => $result) {
                        $arguments ??= $this->arguments($id, $data['arguments']);
                        $taint = $this->substitute($result, $arguments, [[$summary->file, $data['line'], $data['label']]]);
                        $name = $call.':'.$slot;
                        $known = $this->calls[$id][$name] ?? Taint::none();
                        $new = $known->union($taint);
                        if ($new->signature() !== $known->signature()) {
                            $this->calls[$id][$name] = $new;
                            $changed = true;
                        }
                    }
                }
            }
            if (!$changed) {
                break;
            }
        }

        $this->results[$id] = [];
        foreach ($summary->results as $slot => $taint) {
            $taint = $this->resolve($id, $taint);
            if (!$taint->isEmpty()) {
                $this->results[$id][$slot] = $taint;
            }
        }

        $this->reaches[$id] = [];
        foreach ($summary->sinks as $sink) {
            $this->reach($id, $summary->file, $sink['line'], $sink['label'], $this->resolve($id, $sink['taint']));
        }

        $this->writes[$id] = [];
        foreach ($summary->properties as $property => $taint) {
            $this->write($id, $property, $this->resolve($id, $taint));
        }

        foreach ($summary->calls as $data) {
            if ([] === $data['arguments']) {
                continue;
            }
            $arguments = null;
            $step = [[$summary->file, $data['line'], $data['label']]];
            foreach ($this->targets($data['callees']) as $target) {
                if ([] === ($this->reaches[$target] ?? []) && [] === ($this->writes[$target] ?? [])) {
                    continue;
                }
                $arguments ??= $this->arguments($id, $data['arguments']);
                foreach ($this->reaches[$target] ?? [] as $reach) {
                    $this->reach($id, $reach['file'], $reach['line'], $reach['label'], $this->substitute(Taint::from($reach['origin']), $arguments, $step));
                }
                foreach ($this->writes[$target] ?? [] as $property => $taint) {
                    $this->write($id, $property, $this->substitute($taint, $arguments, $step));
                }
            }
        }

        return $this->signature($id) !== $before;
    }

    /**
     * Notes down that a value reaches a dangerous place.
     */
    private function reach(string $id, string $file, int $line, string $label, Taint $taint): void
    {
        $place = $file.':'.$line.':'.$label;
        foreach ($taint->origins() as $origin) {
            if (Origin::SOURCE === $origin->type && !$origin->isHarmless()) {
                foreach (Kind::split($origin->kinds) as $kind) {
                    $key = $place.':'.$kind.':'.$origin->key();
                    if (!isset($this->findings[$key]) || count($origin->steps) < count($this->findings[$key]->steps)) {
                        $this->findings[$key] = new Finding($file, $line, $kind, $label, $origin->describe(), $origin->steps);
                    }
                }
                continue;
            }

            $key = $place.':'.$origin->key();
            $reach = ['file' => $file, 'line' => $line, 'label' => $label, 'origin' => $origin];
            if (Origin::PARAMETER === $origin->type) {
                $known = $this->reaches[$id][$key] ?? null;
                if (null !== $known) {
                    $reach['origin'] = $origin->withKinds($origin->kinds | $known['origin']->kinds);
                }
                $this->reaches[$id][$key] = $reach;
            } elseif (Origin::PROPERTY === $origin->type) {
                $known = $this->propertyReaches[$key] ?? null;
                if (null !== $known) {
                    $reach['origin'] = $origin->withKinds($origin->kinds | $known['origin']->kinds);
                }
                $this->propertyReaches[$key] = $reach;
            }
        }
    }

    private function write(string $id, string $property, Taint $taint): void
    {
        if (!$taint->isEmpty()) {
            $this->writes[$id][$property] = isset($this->writes[$id][$property]) ? $this->writes[$id][$property]->union($taint) : $taint;
        }
    }

    /**
     * Properties are common to all the functions, so they are followed when everything else is known.
     */
    private function followProperties(): void
    {
        /** @var array<string, Taint> $properties */
        $properties = [];
        foreach ($this->writes as $writes) {
            foreach ($writes as $property => $taint) {
                // What depends on a parameter is already in the callers
                $taint = $taint->map(static fn(Origin $origin): Taint => Origin::PARAMETER === $origin->type ? Taint::none() : Taint::from($origin));
                if (!$taint->isEmpty()) {
                    $properties[$property] = isset($properties[$property]) ? $properties[$property]->union($taint) : $taint;
                }
            }
        }

        $arriving = self::arriving($properties);
        /** @var array<string, list<Origin>> $sources what arrives at each property, when some of its keys are read */
        $sources = [];
        /** @var array<string, list<Origin>> $edges */
        $edges = [];
        foreach ($this->propertyReaches as $reach) {
            $origin = $reach['origin'];
            $key = $origin->key().'='.$origin->kinds;
            foreach ($sources[$key] ?? $sources[$key] = self::sources($origin, $properties, $arriving, $edges) as $source) {
                $this->reach('', $reach['file'], $reach['line'], $reach['label'], Taint::from($source->withSteps($origin->steps)));
            }
        }
    }

    /**
     * Sources that arrive at a property through others. Their steps end in the property.
     *
     * @param array<string, Taint> $properties
     * @param array<string, int>   $arriving
     * @param array<string, list<Origin>> $edges what is written in each property, when some of its keys are read, as far as it is known
     *
     * @return list<Origin>
     */
    private static function sources(Origin $property, array $properties, array $arriving, array &$edges): array
    {
        $sources = [];
        $pending = [new Origin($property->type, $property->id, $property->kinds, $property->path)];
        $visited = [];
        while ([] !== $pending) {
            $origin = array_pop($pending);
            $key = $origin->key().'='.$origin->kinds;
            if (isset($visited[$key])) {
                continue;
            }
            $visited[$key] = true;

            $steps = array_merge([['', 0, $origin->id]], $origin->steps);
            foreach ($edges[$key] ?? $edges[$key] = self::edges($origin, $properties, $arriving) as $next) {
                if (Origin::PROPERTY !== $next->type) {
                    $sources[] = $next->withSteps($steps);
                } elseif (!isset($visited[$next->key().'='.$next->kinds])) {
                    $pending[] = $next->withSteps($steps);
                }
            }
        }

        return $sources;
    }

    /**
     * What is written in a property, without what no source reaches.
     *
     * @param array<string, Taint> $properties
     * @param array<string, int>   $arriving
     *
     * @return list<Origin>
     */
    private static function edges(Origin $property, array $properties, array $arriving): array
    {
        if (0 === ($property->kinds & self::through($property, $arriving))) {
            return [];
        }

        $taint = $properties[$property->id] ?? Taint::none();
        foreach ($property->path as $name) {
            $taint = $taint->read($name);
        }

        $edges = [];
        foreach ($taint->keep($property->kinds)->origins() as $origin) {
            if (Origin::PROPERTY !== $origin->type || 0 !== ($origin->kinds & self::through($origin, $arriving))) {
                $edges[] = $origin;
            }
        }

        return $edges;
    }

    /**
     * Kinds that may arrive at each property from a source, without looking at the keys of the arrays. It may be too
     * much, but never too little: most of the properties get nothing, and do not have to be followed.
     *
     * @param array<string, Taint> $properties
     *
     * @return array<string, int>
     */
    private static function arriving(array $properties): array
    {
        $arriving = [];
        $readers = [];
        foreach ($properties as $property => $taint) {
            foreach ($taint->origins() as $origin) {
                if (Origin::PROPERTY === $origin->type) {
                    $readers[$origin->id][] = [$property, $origin];
                } elseif (Origin::SOURCE === $origin->type) {
                    $kinds = 0 !== ($origin->kinds & Kind::INPUT) ? $origin->kinds | self::ANY_FIELD : $origin->kinds;
                    $arriving[$property] = ($arriving[$property] ?? 0) | $kinds;
                }
            }
        }

        $pending = array_keys($arriving);
        while ([] !== $pending) {
            $property = array_pop($pending);
            foreach ($readers[$property] ?? [] as [$reader, $origin]) {
                $known = $arriving[$reader] ?? 0;
                $kinds = self::through($origin, $arriving);
                $arriving[$reader] = $known | ($kinds & $origin->kinds) | ($kinds & (self::ANY_FIELD | self::SECRET_FIELD));
                if ($arriving[$reader] !== $known) {
                    $pending[] = $reader;
                }
            }
        }

        return $arriving;
    }

    /**
     * Kinds that may arrive through a property, when some of its keys are read.
     *
     * @param array<string, int> $arriving
     */
    private static function through(Origin $origin, array $arriving): int
    {
        $kinds = $arriving[$origin->id] ?? 0;
        if (0 !== ($kinds & self::ANY_FIELD)) {
            foreach ($origin->path as $name) {
                if (Names::isSecret($name)) {
                    $kinds |= self::SECRET_FIELD;
                }
            }
        }

        return 0 !== ($kinds & self::SECRET_FIELD) ? $kinds | Kind::SECRET : $kinds;
    }

    /**
     * Replaces the results of calls.
     */
    private function resolve(string $id, Taint $taint): Taint
    {
        return $taint->map(function (Origin $origin) use ($id): Taint {
            if (Origin::CALL !== $origin->type) {
                return Taint::from($origin);
            }

            return self::at($this->calls[$id][$origin->id] ?? Taint::none(), $origin);
        });
    }

    /**
     * Replaces the parameters of a function by the arguments of a call.
     *
     * @param array<int, Taint>                $arguments
     * @param list<array{string, int, string}> $steps
     */
    private function substitute(Taint $taint, array $arguments, array $steps): Taint
    {
        return $taint->map(static function (Origin $origin) use ($arguments, $steps): Taint {
            if (Origin::PARAMETER !== $origin->type) {
                return Taint::from($origin)->withSteps($steps);
            }

            return self::at($arguments[(int) $origin->id] ?? Taint::none(), $origin, $steps);
        });
    }

    /**
     * The part of a value that an origin reads.
     *
     * @param list<array{string, int, string}> $steps
     */
    private static function at(Taint $taint, Origin $origin, array $steps = []): Taint
    {
        foreach ($origin->path as $key) {
            $taint = $taint->read($key);
        }

        return $taint->keep($origin->kinds)->withSteps(array_merge($steps, $origin->steps));
    }

    /**
     * @param array<int, Taint> $arguments
     *
     * @return array<int, Taint>
     */
    private function arguments(string $id, array $arguments): array
    {
        return array_map(fn(Taint $taint): Taint => $this->resolve($id, $taint), $arguments);
    }

    /**
     * Summaries of the functions that a call may run.
     *
     * @param list<string> $callees
     *
     * @return list<string>
     */
    private function targets(array $callees): array
    {
        $key = implode(' ', $callees);
        if (isset($this->targets[$key])) {
            return $this->targets[$key];
        }

        $targets = [];
        foreach ($callees as $callee) {
            if (isset($this->functions[$callee])) {
                $targets = array_merge($targets, $this->functions[$callee]);
                continue;
            }
            // A method of an interface, or an abstract one
            [$class, $method] = explode('::', $callee, 2) + [1 => ''];
            foreach ($this->descendants[$class] ?? [] as $descendant) {
                $targets = array_merge($targets, $this->functions[$descendant.'::'.$method] ?? []);
            }
        }

        return $this->targets[$key] = array_values(array_unique($targets));
    }

    private function signature(string $id): string
    {
        $parts = [];
        foreach ($this->results[$id] ?? [] as $slot => $taint) {
            $parts[] = $slot.'='.$taint->signature();
        }
        foreach ($this->reaches[$id] ?? [] as $key => $reach) {
            $parts[] = $key.'='.$reach['origin']->kinds;
        }
        foreach ($this->writes[$id] ?? [] as $property => $taint) {
            $parts[] = $property.'='.$taint->signature();
        }
        sort($parts);

        return implode("\n", $parts);
    }
}
