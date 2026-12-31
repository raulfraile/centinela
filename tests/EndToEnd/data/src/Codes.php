<?php

namespace Centinela\Tests\EndToEnd\Data;

final class Codes
{
    public static function create(): string
    {
        return md5(uniqid());
    }

    public static function label(string $text): string
    {
        return 'Value: '.$text;
    }
}
