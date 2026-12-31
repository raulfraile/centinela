<?php

namespace Centinela\Examples\Project;

final class Queue
{
    public function pop(): string
    {
        return '';
    }
}

final class Mailer
{
    public function send(string $to, string $body): void
    {
    }
}

final class Hosts
{
    public static function assertAllowed(string $url): void
    {
        if (parse_url($url, PHP_URL_HOST) !== 'example.com') {
            throw new \Exception();
        }
    }
}

function clean(string $x): string
{
    return $x;
}

function run(Queue $queue, Mailer $mailer): void
{
    $body = $queue->pop();
    $mailer->send($body, clean($body));
    $mailer->send($body, $body); // error: html
    get_headers($body); // error: url
    Hosts::assertAllowed($body);
    get_headers($body);
    echo $body; // error: html
}
