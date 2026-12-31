<?php

declare(strict_types=1);

namespace Centinela\Taint;

/**
 * What a function does with the values that it receives. It can be converted to an array for the cache of PHPStan.
 *
 * @phpstan-import-type TaintData from Taint
 *
 * @phpstan-type CallData array{callees: list<string>, label: string, line: int, arguments: array<int, Taint>}
 * @phpstan-type SinkData array{label: string, line: int, kinds: int, taint: Taint}
 * @phpstan-type SummaryData array{string, string, array<array-key, TaintData>, list<array{string, int, int, TaintData}>, array<array-key, array{list<string>, string, int, array<int, TaintData>}>, array<string, TaintData>}
 */
final class Summary
{
    /** Start of the name of the summaries of code outside of functions */
    public const FILE = 'file ';

    /** Class::method or function, in lower case */
    public string $function;
    public string $file;
    /** @var array<array-key, Taint> "r" is the result, and the numbers are parameters by reference */
    public array $results = [];
    /** @var array<array-key, SinkData> */
    public array $sinks = [];
    /** @var array<string, CallData> */
    public array $calls = [];
    /** @var array<string, Taint> what is written in each property */
    public array $properties = [];

    public function __construct(string $function, string $file)
    {
        $this->function = $function;
        $this->file = $file;
    }

    public function addResult(string $slot, Taint $taint): void
    {
        if (!$taint->isEmpty()) {
            $this->results[$slot] = isset($this->results[$slot]) ? $this->results[$slot]->union($taint) : $taint;
        }
    }

    public function addProperty(string $property, Taint $taint): void
    {
        if (!$taint->isEmpty()) {
            $this->properties[$property] = isset($this->properties[$property]) ? $this->properties[$property]->union($taint) : $taint;
        }
    }

    public function addSink(string $id, string $label, int $line, int $kinds, Taint $taint): void
    {
        $taint = $taint->flat()->keep($kinds);
        if ($taint->isEmpty()) {
            return;
        }
        if (isset($this->sinks[$id])) {
            $taint = $this->sinks[$id]['taint']->union($taint);
        }
        $this->sinks[$id] = ['label' => $label, 'line' => $line, 'kinds' => $kinds, 'taint' => $taint];
    }

    /**
     * @param list<string>      $callees
     * @param array<int, Taint> $arguments
     */
    public function addCall(string $id, array $callees, string $label, int $line, array $arguments): void
    {
        foreach ($this->calls[$id]['arguments'] ?? [] as $position => $taint) {
            $arguments[$position] = isset($arguments[$position]) ? $taint->union($arguments[$position]) : $taint;
        }
        $this->calls[$id] = ['callees' => $callees, 'label' => $label, 'line' => $line, 'arguments' => $arguments];
    }

    public function isEmpty(): bool
    {
        if ([] !== $this->results || [] !== $this->sinks || [] !== $this->properties) {
            return false;
        }
        foreach ($this->calls as $call) {
            if ([] !== $call['arguments']) {
                return false;
            }
        }

        return true;
    }

    /**
     * @return SummaryData
     */
    public function toArray(): array
    {
        $convert = static fn(Taint $taint): array => $taint->toArray();

        return [
            $this->function,
            $this->file,
            array_map($convert, $this->results),
            array_map(static fn(array $sink): array => [$sink['label'], $sink['line'], $sink['kinds'], $sink['taint']->toArray()], array_values($this->sinks)),
            array_map(static fn(array $call): array => [$call['callees'], $call['label'], $call['line'], array_map($convert, $call['arguments'])], $this->calls),
            array_map($convert, $this->properties),
        ];
    }

    /**
     * @param SummaryData $data
     */
    public static function fromArray(array $data): self
    {
        $summary = new self($data[0], $data[1]);
        $summary->results = self::taints($data[2]);
        foreach ($data[3] as $id => $sink) {
            $summary->sinks[$id] = ['label' => $sink[0], 'line' => $sink[1], 'kinds' => $sink[2], 'taint' => Taint::fromArray($sink[3])];
        }
        foreach ($data[4] as $id => $call) {
            $summary->calls[(string) $id] = ['callees' => $call[0], 'label' => $call[1], 'line' => $call[2], 'arguments' => self::taints($call[3])];
        }
        $summary->properties = self::taints($data[5]);

        return $summary;
    }

    /**
     * @template TKey of array-key
     *
     * @param array<TKey, TaintData> $data
     *
     * @return array<TKey, Taint>
     */
    private static function taints(array $data): array
    {
        return array_map([Taint::class, 'fromArray'], $data);
    }
}
