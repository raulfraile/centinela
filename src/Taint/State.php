<?php

declare(strict_types=1);

namespace Centinela\Taint;

/**
 * What each variable carries at one point of a function.
 */
final class State
{
    /** @var array<string, Taint> variables, and properties as "variable->name" */
    public array $values = [];
    /** The code after this point does not run */
    public bool $dead = false;
    /** The output is not HTML, because of a Content-Type header */
    public bool $plain = false;

    /**
     * Merges the state of another branch.
     */
    public function join(self $other): void
    {
        if ($other->dead) {
            return;
        }
        if ($this->dead) {
            $this->values = $other->values;
            $this->plain = $other->plain;
            $this->dead = false;

            return;
        }

        $this->plain = $this->plain && $other->plain;
        foreach ($this->values as $name => $value) {
            if (isset($other->values[$name])) {
                $this->values[$name] = $value->union($other->values[$name]);
            } elseif (false !== strpos($name, '->') || false !== strpos($name, '::')) {
                // Unknown in the other branch: it has to be looked up again
                unset($this->values[$name]);
            }
        }
        foreach ($other->values as $name => $value) {
            if (!isset($this->values[$name]) && false === strpos($name, '->') && false === strpos($name, '::')) {
                $this->values[$name] = $value;
            }
        }
    }

    public function forgetProperties(string $variable): void
    {
        foreach ($this->values as $name => $value) {
            if (0 === strpos($name, $variable.'->')) {
                unset($this->values[$name]);
            }
        }
    }

    public function signature(): string
    {
        $parts = [];
        foreach ($this->values as $name => $value) {
            $parts[] = $name.'='.$value->signature();
        }
        sort($parts);

        return ($this->dead ? 'dead' : '').implode("\n", $parts);
    }
}
