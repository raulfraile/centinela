<?php

namespace Centinela\Examples\Modern;

enum Color: string
{
    case Red = 'red';
}

final class Body
{
    private function __construct(private readonly array $data, public readonly int $size = 0)
    {
    }

    public static function fromInput(): self
    {
        $data = json_decode($_POST['json'], true, 32, JSON_THROW_ON_ERROR);

        return new self($data);
    }

    public function string(string $field): string
    {
        $value = $this->optional($field);
        if ($value === null || trim($value) === '') {
            return '';
        }

        return $value;
    }

    public function optional(string $field): ?string
    {
        $value = $this->data[$field] ?? null;

        return \is_string($value) ? $value : null;
    }
}

class Child extends Base
{
}

class Base
{
    public function __construct(protected string $name)
    {
    }

    public function show(): void
    {
        echo $this->name; // error: html
    }
}

function show(string $a, string $b = '', string ...$rest): void
{
    echo $a;
    echo $b; // error: html
    echo $rest[0];
    echo $rest[1]; // error: html
}

function modern(?Body $body): void
{
    $body = Body::fromInput();
    echo $body->string('name'); // error: html
    echo $body?->size;
    echo $body?->optional('x'); // error: html
    (new Child($_GET['x']))->show();
    show(b: $_GET['b'], a: 'fixed');
    show('a', 'b', 'c', $_GET['x']);
    echo Color::from($_GET['color'])->value;
    echo match ($_GET['kind']) { // error: html
        'a' => 'fixed',
        'b' => $_GET['b'],
        default => throw new \Exception(),
    };
    $show = trim(...);
    echo $show('x');
}
