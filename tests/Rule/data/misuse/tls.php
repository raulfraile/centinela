<?php

namespace Centinela\Examples\Tls;

use Symfony\Component\HttpClient\HttpClient;
use Symfony\Contracts\HttpClient\HttpClientInterface;

function curl($handle, bool $verify): void
{
    curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, false); // error: tlsVerification
    curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, 0); // error: tlsVerification
    curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, true);
    curl_setopt($handle, CURLOPT_SSL_VERIFYPEER, $verify);
    curl_setopt($handle, CURLOPT_SSL_VERIFYHOST, 1); // error: tlsVerification
    curl_setopt($handle, CURLOPT_SSL_VERIFYHOST, 2);
    $options = [CURLOPT_RETURNTRANSFER => false];
    curl_setopt_array($handle, $options);
    $options[CURLOPT_SSL_VERIFYPEER] = false;
    curl_setopt_array($handle, $options); // error: tlsVerification
}

function streams(): void
{
    stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]]); // error: tlsVerification, tlsVerification
    stream_context_create(['ssl' => ['allow_self_signed' => true]]); // error: tlsVerification
    stream_context_create(['ssl' => ['verify_peer' => true]]);
    stream_context_create(['http' => ['method' => 'POST']]);
}

function client(HttpClientInterface $client): void
{
    $client->request('GET', 'https://example.com', ['verify_peer' => false]); // error: tlsVerification
    $client->request('GET', 'https://example.com', ['timeout' => 0]);
    HttpClient::create(['verify_host' => false]); // error: tlsVerification
    $client->withOptions(['verify_peer' => true]);
}
