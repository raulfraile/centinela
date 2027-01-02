<?php

namespace Centinela\Examples\Symfony;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\QueryBuilder;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Attribute\MapQueryParameter;
use Symfony\Component\HttpKernel\Attribute\MapRequestPayload;
use Symfony\Component\Process\Process;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final class Payload
{
    public string $name = '';
    public int $age = 0;
}

final class Controller
{
    private const CODE = '\w+';

    private Connection $connection;
    private HttpClientInterface $client;

    public function __construct(Connection $connection, HttpClientInterface $client)
    {
        $this->connection = $connection;
        $this->client = $client;
    }

    public function queries(Request $request, QueryBuilder $builder): void
    {
        $this->connection->executeQuery('SELECT '.$request->query->get('id')); // error: sql
        $this->connection->executeQuery('SELECT '.$request->query->getInt('id'));
        $this->connection->executeQuery('SELECT '.$request->attributes->get('id'));
        $this->connection->executeQuery('SELECT ?', [$request->query->get('id')]);
        $this->connection->executeQuery('SELECT '.$this->connection->quote($request->getContent()));
        $builder->where('a = '.$request->headers->get('x')); // error: sql
        $builder->where('a = :a')->setParameter('a', $request->headers->get('x'));
        $sort = $request->query->get('sort', 'name');
        if (!\in_array($sort, ['name', 'date'], true)) {
            $sort = 'name';
        }
        $builder->orderBy($sort);
        $builder->orderBy($request->query->all()['sort']); // error: sql
    }

    public function responses(Request $request): Response
    {
        $name = $request->request->get('name');
        if ($request->getMethod() === 'A') {
            return new JsonResponse($name);
        }
        if ($request->getMethod() === 'B') {
            return new Response($name, 200, ['Content-Type' => 'text/csv']);
        }

        if ($request->getMethod() === 'C') {
            return new Response($name, 200, ['Content-Type' => $name, 'Content-Security-Policy' => "default-src 'none'; sandbox"]);
        }

        if ($request->getMethod() === 'D') {
            return new Response($name, 200, ['Content-Type' => 'image/'.$request->query->get('extension')]); // error: html
        }
        if ($request->getMethod() === 'E') {
            return new Response($name, 200, ['Content-Type' => 'text/plain; charset='.ini_get('default_charset')]);
        }

        return new Response('Hello '.$name); // error: html
    }

    public function redirects(Request $request): Response
    {
        if ($request->getMethod() === 'A') {
            return new RedirectResponse('/users/'.$request->query->get('id'));
        }
        if ($request->getMethod() === 'B') {
            return new RedirectResponse('https://example.com/?x='.$request->query->get('id'));
        }

        return new RedirectResponse($request->query->get('to')); // error: redirect
    }

    public function others(Request $request): void
    {
        Process::fromShellCommandline('ls '.$request->getContent()); // error: shell
        new Process(['ls', $request->getContent()]);
        $this->client->request('GET', $request->getContent()); // error: url
        $this->client->request('GET', 'https://example.com/'.$request->getContent());
    }

    #[Route('/show/{name}/{id<\d+>}/{page}', name: 'show')]
    public function route(string $name, string $id, int $page, string $other): Response
    {
        echo $id;
        echo $page;
        echo $other;

        return new Response($name); // error: html
    }

    #[Route('/files/{name}/{path}/{slug}/{code}', requirements: ['path' => '.+', 'slug' => '[a-z0-9-]+', 'code' => self::CODE])]
    public function files(string $name, string $path, string $slug, string $code): void
    {
        unlink('/data/'.$name);
        unlink('/data/'.$path); // error: path
        echo $slug;
        echo $code; // error: html
        echo $name; // error: html
    }

    public function parameter(
        #[MapQueryParameter]
        string $q
    ): void {
        echo $q; // error: html
    }

    public function payload(
        #[MapRequestPayload]
        Payload $payload
    ): void {
        echo $payload->age;
        echo $payload->name; // error: html
    }
}

function bags(Request $request, \Symfony\Component\Filesystem\Filesystem $files): void
{
    echo $request->query->filter('x'); // error: html
    echo $request->query->filter('x', null, FILTER_VALIDATE_INT);
    foreach ($request->query->keys() as $key) {
        echo $key; // error: html
    }
    echo implode(', ', $request->headers->keys()); // error: html
    echo $request->getHost();
    get_headers('https://'.$request->getHost()); // error: url
    get_headers($request->getSchemeAndHttpHost().'/status'); // error: url
    $files->chmod('/data/'.$request->query->get('x'), 0600); // error: path
    $files->chmod('/data/x', 0600);
}

function login(Request $request, \Symfony\Component\Security\Http\HttpUtils $utils): void
{
    $utils->createRedirectResponse($request, $request->query->get('to')); // error: redirect
    $utils->createRedirectResponse($request, 'home');
}
