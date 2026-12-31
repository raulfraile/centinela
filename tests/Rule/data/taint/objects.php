<?php

namespace Centinela\Examples\Objects;

interface Store
{
    public function find(string $id): void;
}

final class SqlStore implements Store
{
    private \PDO $db;
    private string $table = 'x';

    public function __construct(\PDO $db)
    {
        $this->db = $db;
    }

    public function find(string $id): void
    {
        $this->db->query("SELECT $id"); // error: sql
        $this->db->query('SELECT '.$this->table);
    }
}

final class Message
{
    private string $text;
    private int $count;
    private string $fixed;

    public function __construct(string $text, int $count)
    {
        $this->text = $text;
        $this->count = $count;
        $this->fixed = 'fixed';
    }

    public function getText(): string
    {
        return $this->text;
    }

    public function show(): void
    {
        echo $this->text; // error: html
        echo $this->count;
        echo $this->fixed;
        $this->text = 'clean';
        echo $this->text;
    }
}

final class Controller
{
    private Store $store;

    public function __construct(Store $store)
    {
        $this->store = $store;
    }

    public function run(): void
    {
        $this->store->find($_GET['id']);
        $message = new Message($_POST['text'], 1);
        echo $message->getText(); // error: html
        $message->show();
    }
}

trait Printing
{
    public function output(string $x): void
    {
        echo $x; // error: html
    }
}

final class PrinterA
{
    use Printing;

    public function run(): void
    {
        $this->output($_GET['x']);
    }
}

final class PrinterB
{
    use Printing;

    public function run(): void
    {
        $this->output('x');
    }
}

final class Post
{
    private ?Author $author = null;

    public function getAuthor(): ?Author
    {
        return $this->author;
    }
}

final class Author
{
    private ?string $name = null;

    public function getName(): ?string
    {
        return $this->name;
    }

    public function setName(string $name): self
    {
        $this->name = $name;

        return $this;
    }
}

function nullable(Post $post, Author $author): void
{
    $author->setName($_GET['name']);
    echo $post->getAuthor()->getName(); // error: html
}
