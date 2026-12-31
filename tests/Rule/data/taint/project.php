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
    public function isAllowed(string $name, string $url): bool
    {
        return $url === 'https://example.com';
    }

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

function checks(Hosts $hosts): ?string
{
    $url = $_GET['url'];
    if ($hosts->isAllowed('a', $url)) {
        get_headers($url);
        echo $url; // error: html
    }
    get_headers($url); // error: url
    if ('' === $url || !$hosts->isAllowed('a', $url)) {
        return null;
    }
    get_headers($url);

    return $url;
}

function usesChecks(Hosts $hosts): void
{
    get_headers((string) checks($hosts));
    echo checks($hosts); // error: html
}
