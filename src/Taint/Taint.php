<?php

declare(strict_types=1);

namespace Centinela\Taint;

/**
 * What a value carries. Arrays may have different taint in each known key. Immutable.
 *
 * @phpstan-import-type Step from Origin
 *
 * @phpstan-type TaintData array{list<array{string, string, int, list<string>, list<Step>}>, array<array-key, mixed>}
 */
final class Taint
{
    private const MAX_DEPTH = 3;
    private const MAX_ELEMENTS = 40;
    private const MAX_ORIGINS = 40;

    private static ?self $none = null;

    /** @var array<string, Origin> taint of the value and of the keys that are not in $elements */
    private array $origins;
    /** @var array<array-key, self> */
    private array $elements;
    /** The value is exactly the one of the origin, not a part of it nor a longer text */
    private bool $whole = false;
    /** The value is a path without ".." */
    private bool $canonical = false;

    /**
     * @param array<string, Origin>  $origins
     * @param array<array-key, self> $elements
     */
    private function __construct(array $origins, array $elements)
    {
        $this->origins = $origins;
        $this->elements = $elements;
    }

    public static function none(): self
    {
        return self::$none ?? self::$none = new self([], []);
    }

    public static function from(Origin $origin): self
    {
        if (0 === $origin->kinds) {
            return self::none();
        }
        $taint = new self([$origin->key() => $origin], []);
        $taint->whole = true;

        return $taint;
    }

    public function isEmpty(): bool
    {
        if ([] !== $this->origins) {
            return false;
        }
        foreach ($this->elements as $element) {
            if (!$element->isEmpty()) {
                return false;
            }
        }

        return true;
    }

    public function isWhole(): bool
    {
        return $this->whole;
    }

    /**
     * The same taint, for a value that comes from this one but is different.
     */
    public function changed(): self
    {
        return $this->whole || $this->canonical ? new self($this->origins, $this->elements) : $this;
    }

    public function isCanonical(): bool
    {
        return $this->canonical;
    }

    public function asCanonical(): self
    {
        $copy = new self($this->origins, $this->elements);
        $copy->canonical = true;

        return $copy;
    }

    public function union(self $other): self
    {
        if ($this === $other || ([] === $other->origins && [] === $other->elements && [] === $this->elements)) {
            return $this;
        }
        if ([] === $this->origins && [] === $this->elements && [] === $other->elements) {
            return $other;
        }

        $origins = self::merge($this->origins, $other->origins);
        $elements = [];
        foreach ($this->elements + $other->elements as $key => $unused) {
            $elements[$key] = $this->read((string) $key)->union($other->read((string) $key));
        }

        $taint = new self($origins, $elements);
        $taint->whole = $this->whole && $other->whole;
        $taint->canonical = $this->canonical && $other->canonical;

        return $taint;
    }

    /**
     * Taint of an element. The key is null when it is not known.
     */
    public function read(?string $key): self
    {
        if (null === $key || Origin::ANY === $key) {
            return $this->readAny();
        }
        // The keys of the known elements are written in the code
        if (isset($this->elements[$key])) {
            return $this->elements[$key];
        }
        if ([] === $this->origins) {
            return self::none();
        }

        $origins = [];
        foreach ($this->origins as $origin) {
            $origin = $origin->read($key);
            $origins[$origin->key()] = $origin;
        }

        $taint = new self($origins, []);
        $taint->whole = $this->whole;

        return $taint;
    }

    private function readAny(): self
    {
        // One of several fields: it may be the password, but most of the times it is another one
        $taint = count($this->elements) > 1 ? $this->flat()->remove(Kind::PRIVATE) : $this->flat();
        $origins = [];
        foreach ($taint->origins as $origin) {
            $origin = $origin->read(Origin::ANY);
            $key = $origin->key();
            $origins[$key] = isset($origins[$key]) ? $origin->withKinds($origin->kinds | $origins[$key]->kinds) : $origin;
        }

        $result = new self($origins, []);
        $result->whole = $taint->whole;
        $result->canonical = $taint->canonical;

        return $result;
    }

    public function write(?string $key, self $value): self
    {
        if (null !== $key && (isset($this->elements[$key]) || count($this->elements) < self::MAX_ELEMENTS)) {
            $elements = $this->elements;
            $elements[$key] = $value->limit(self::MAX_DEPTH - 1);

            return new self($this->origins, $elements);
        }

        $value = $value->flat();
        if ($value->isEmpty()) {
            return $this;
        }

        $elements = [];
        foreach ($this->elements as $name => $element) {
            $elements[$name] = $element->union($value);
        }

        return new self(self::merge($this->origins, $value->origins), $elements);
    }

    /**
     * All the taint, without distinguishing keys.
     */
    public function flat(): self
    {
        if ([] === $this->elements) {
            return $this;
        }

        $origins = $this->origins;
        foreach ($this->elements as $element) {
            $origins = self::merge($origins, $element->flat()->origins);
        }

        return new self($origins, []);
    }

    /**
     * @return array<string, Origin>
     */
    public function origins(): array
    {
        return $this->flat()->origins;
    }

    /**
     * Keeps only these kinds.
     */
    public function keep(int $kinds): self
    {
        $origins = [];
        $isSame = true;
        foreach ($this->origins as $key => $origin) {
            $kept = $origin->kinds & $kinds;
            if ($kept !== $origin->kinds) {
                $isSame = false;
            }
            if (0 !== $kept) {
                $origins[$key] = $origin->withKinds($kept);
            }
        }
        $elements = [];
        foreach ($this->elements as $key => $element) {
            $elements[$key] = $element->keep($kinds);
            if ($elements[$key] !== $element) {
                $isSame = false;
            }
        }

        return $isSame ? $this : $this->with($origins, $elements);
    }

    public function remove(int $kinds): self
    {
        return $this->keep(~$kinds);
    }

    /**
     * @param list<Step> $steps
     */
    public function withSteps(array $steps): self
    {
        if ([] === $steps) {
            return $this;
        }
        $origins = [];
        foreach ($this->origins as $origin) {
            $origin = $origin->withSteps($steps);
            $key = $origin->key();
            $origins[$key] = isset($origins[$key]) ? $origins[$key]->withKinds($origins[$key]->kinds | $origin->kinds) : $origin;
        }
        $elements = [];
        foreach ($this->elements as $key => $element) {
            $elements[$key] = $element->withSteps($steps);
        }

        return $this->with($origins, $elements);
    }

    /**
     * Replaces each origin.
     *
     * @param callable(Origin): self $callback
     */
    public function map(callable $callback): self
    {
        $result = null;
        foreach ($this->origins as $origin) {
            $part = $callback($origin);
            $result = null === $result ? $part : $result->union($part);
        }
        $result ??= self::none();

        if ([] !== $this->elements) {
            $elements = [];
            foreach ($this->elements as $key => $element) {
                $elements[$key] = $element->map($callback);
            }
            // A known key replaces whatever the whole value has
            $result = new self($result->origins, $elements + $result->elements);
        }

        if ($this->canonical !== $result->canonical || $this->whole !== $result->whole) {
            $result = new self($result->origins, $result->elements);
            $result->canonical = $this->canonical;
            $result->whole = $this->whole;
        }

        return $result;
    }

    /**
     * @param array<string, Origin>  $origins
     * @param array<array-key, self> $elements
     */
    private function with(array $origins, array $elements): self
    {
        $copy = new self($origins, $elements);
        $copy->whole = $this->whole;
        $copy->canonical = $this->canonical;

        return $copy;
    }

    /**
     * Two values with the same signature are equal, except for the steps.
     */
    public function signature(): string
    {
        $parts = [];
        foreach ($this->origins as $key => $origin) {
            $parts[] = $key.'='.$origin->kinds;
        }
        sort($parts);

        $elements = [];
        foreach ($this->elements as $key => $element) {
            $elements[] = $key.':'.$element->signature();
        }
        sort($elements);

        return implode(',', $parts).'{'.implode(';', $elements).'}';
    }

    /**
     * @return TaintData
     */
    public function toArray(): array
    {
        $elements = [];
        foreach ($this->elements as $key => $element) {
            $elements[$key] = $element->toArray();
        }

        return [array_map(static fn(Origin $origin): array => $origin->toArray(), array_values($this->origins)), $elements];
    }

    /**
     * @param TaintData $data
     */
    public static function fromArray(array $data): self
    {
        $origins = [];
        foreach ($data[0] as $item) {
            $origin = Origin::fromArray($item);
            $origins[$origin->key()] = $origin;
        }

        $elements = [];
        foreach ($data[1] as $key => $element) {
            /** @var TaintData $element */
            $elements[$key] = self::fromArray($element);
        }

        return new self($origins, $elements);
    }

    private function limit(int $depth): self
    {
        if ([] === $this->elements) {
            return $this;
        }
        if ($depth <= 0) {
            return $this->flat();
        }

        $elements = [];
        foreach ($this->elements as $key => $element) {
            $elements[$key] = $element->limit($depth - 1);
        }

        return new self($this->origins, $elements);
    }

    /**
     * @param array<string, Origin> $first
     * @param array<string, Origin> $second
     *
     * @return array<string, Origin>
     */
    private static function merge(array $first, array $second): array
    {
        foreach ($second as $key => $origin) {
            if (isset($first[$key])) {
                $first[$key] = $first[$key]->withKinds($first[$key]->kinds | $origin->kinds);
            } elseif (count($first) < self::MAX_ORIGINS) {
                $first[$key] = $origin;
            }
        }

        return $first;
    }
}
