<?php

declare(strict_types=1);

namespace Centinela\Taint;

/**
 * Where a dangerous value comes from: a source, or something that is only known when the functions are linked.
 *
 * @phpstan-type Step array{string, int, string}
 */
final class Origin
{
    /** User input. The id is its description */
    public const SOURCE = 's';
    /** A parameter of the function. The id is its position */
    public const PARAMETER = 'p';
    /** The result of a call. The id is the call, a colon, and "r" or the position of an argument by reference */
    public const CALL = 'c';
    /** A property. The id is Class::$name */
    public const PROPERTY = 'o';

    /** Read the keys of an array, and not its values */
    public const KEYS = '(keys)';

    /** Read an element of an array, without knowing which one */
    public const ANY = '(any)';

    private const MAX_PATH = 2;
    private const MAX_STEPS = 8;

    public string $type;
    public string $id;
    /** @var list<string> keys read from the value */
    public array $path;
    public int $kinds;
    /** @var list<Step> file, line and description of each step */
    public array $steps;
    /** It is used all the time, and never changes */
    private ?string $key = null;

    /**
     * @param list<string> $path
     * @param list<Step>   $steps
     */
    public function __construct(string $type, string $id, int $kinds, array $path = [], array $steps = [])
    {
        $this->type = $type;
        $this->id = $id;
        $this->kinds = $kinds;
        $this->path = $path;
        $this->steps = $steps;
    }

    public function key(): string
    {
        if (null !== $this->key) {
            return $this->key;
        }
        $key = $this->type.$this->id.'|'.implode('|', $this->path);
        if (self::SOURCE === $this->type && isset($this->steps[0])) {
            $key .= '@'.$this->steps[0][0].':'.$this->steps[0][1];
        }

        return $this->key = $key;
    }

    public function withKinds(int $kinds): self
    {
        if ($kinds === $this->kinds) {
            return $this;
        }
        $copy = clone $this;
        $copy->kinds = $kinds;

        return $copy;
    }

    /**
     * Whether it is a part of a source that does not come from the user.
     */
    public function isHarmless(): bool
    {
        if (self::SOURCE !== $this->type || [] === $this->path) {
            return false;
        }
        // Most of $_SERVER comes from the server, not from the client
        if ('$_SERVER' === $this->id) {
            return self::KEYS !== $this->path[0] && 0 === preg_match('/^(?:HTTP_|REQUEST_URI$|QUERY_STRING$|PATH_INFO$|ORIG_PATH_INFO$|PHP_SELF$|PATH_TRANSLATED$|PHP_AUTH_)/', $this->path[0]);
        }

        // What is inside of a signed text is not its signature
        return Kind::MAC === $this->kinds;
    }

    public function read(string $key): self
    {
        if (count($this->path) >= self::MAX_PATH) {
            return $this;
        }

        // The input itself, and not one of its fields
        if (self::ANY === $key && self::SOURCE === $this->type) {
            return $this;
        }

        // $_POST['password'], or the same field of the body of a request
        $kinds = self::SOURCE === $this->type && 0 !== ($this->kinds & Kind::INPUT) && Names::isSecret($key) ? $this->kinds | Kind::SECRET : $this->kinds;

        return new self($this->type, $this->id, $kinds, array_merge($this->path, [$key]), $this->steps);
    }

    /**
     * @param list<Step> $steps
     */
    public function withSteps(array $steps): self
    {
        if ([] === $steps || count($this->steps) >= self::MAX_STEPS) {
            return $this;
        }

        $copy = clone $this;
        $copy->steps = array_slice(array_merge($this->steps, $steps), 0, self::MAX_STEPS);
        if ([] === $this->steps) {
            $copy->key = null; // the first step is part of it
        }

        return $copy;
    }

    public function describe(): string
    {
        $description = $this->id;
        foreach ($this->path as $key) {
            $description .= self::KEYS === $key || self::ANY === $key ? '' : "['".$key."']";
        }

        return $description;
    }

    /**
     * @return array{string, string, int, list<string>, list<Step>}
     */
    public function toArray(): array
    {
        return [$this->type, $this->id, $this->kinds, $this->path, $this->steps];
    }

    /**
     * @param array{string, string, int, list<string>, list<Step>} $data
     */
    public static function fromArray(array $data): self
    {
        return new self(...$data);
    }
}
