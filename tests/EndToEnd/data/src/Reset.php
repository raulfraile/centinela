<?php

namespace Centinela\Tests\EndToEnd\Data;

final class Reset
{
    /** @centinela-secret */
    private string $answer = 'blue';
    private string $token = '';

    public function start(): void
    {
        $this->token = Codes::create();
        error_log(Codes::label($this->answer));
        file_get_contents('https://example.com/?answer='.$this->answer); // leakUrl is disabled by default
    }

    public function token(): string
    {
        return $this->token;
    }
}
