<?php

namespace Centinela\Examples\Leaks;

use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final class Patient
{
    /** @var string */
    public $name = '';
    /**
     * @var float
     *
     * @centinela-private
     */
    private $weight = 70.5;
    /** @centinela-private */
    private string $diagnosis;

    public function __construct(string $diagnosis)
    {
        $this->diagnosis = $diagnosis;
    }

    public function weight(): float
    {
        return $this->weight;
    }

    public function diagnosis(): string
    {
        return $this->diagnosis;
    }

    /** @centinela-secret */
    public function key(): string
    {
        return 'x';
    }

    public function isHeavy(): bool
    {
        return $this->weight > 100;
    }
}

final class Login
{
    private LoggerInterface $logger;
    private HttpClientInterface $client;

    public function __construct(LoggerInterface $logger, HttpClientInterface $client)
    {
        $this->logger = $logger;
        $this->client = $client;
    }

    public function request(Request $request): void
    {
        $password = (string) $request->request->get('password');
        $this->logger->info('Login with '.$password); // error: leak.log
        $this->logger->info('Login', ['password' => $password, 'user' => $request->request->get('user')]); // error: leak.log
        $this->logger->info('Login', ['user' => $request->request->get('user')]);
        $this->logger->info('Login', ['length' => strlen($password), 'hash' => hash('sha256', $password), 'ok' => $password === 'x']);
        $this->logger->log('info', 'Token '.$request->query->get('csrf_token'));
        if (ctype_alnum($password)) {
            error_log($password); // error: leak.log
        }
        error_log(password_hash($password, PASSWORD_DEFAULT));
    }

    public function user(PasswordAuthenticatedUserInterface $user): void
    {
        throw new \RuntimeException('Bad hash '.$user->getPassword()); // error: leak.exception
    }

    public function patient(Patient $patient): void
    {
        $this->logger->info('Weight: '.$patient->weight()); // error: leak.log
        $this->logger->info(sprintf('Weight: %d kg', $patient->weight())); // error: leak.log
        $this->logger->info('Heavy', ['heavy' => $patient->isHeavy(), 'name' => $patient->name]);
        $this->client->request('POST', 'https://example.com/ai', ['json' => ['text' => $patient->diagnosis()]]); // error: leak.api
        $this->client->request('GET', 'https://example.com/?key='.$patient->key()); // error: leak.url
        $this->client->request('GET', 'https://example.com/', ['headers' => ['X-Key' => $patient->key()]]);
        $this->write($patient->key());
    }

    private function write(string $text): void
    {
        $this->logger->info($text); // error: leak.log
    }

    /**
     * @centinela-private $iban
     */
    public function account(string $iban, string $name): void
    {
        $this->logger->info($name);
        $this->logger->info($iban); // error: leak.log
        $this->logger->info(mask($iban));
    }
}

function mask(string $text): string
{
    return substr($text, -4);
}

function environment(): void
{
    var_dump(getenv('STRIPE_API_KEY')); // error: leak.output
    var_dump(getenv('LANG'));
    $key = $_ENV['APP_SECRET'];
    print_r($key); // error: leak.output
    $text = print_r($key, true);
    throw new \InvalidArgumentException($text); // error: leak.exception
}

/** The field is read long after the input was stored, through two properties */
final class Form
{
    /** @var array<string, string> */
    private array $fields;

    public function __construct(Request $request)
    {
        $this->fields = $request->request->all();
    }

    /** @return array<string, string> */
    public function fields(): array
    {
        return $this->fields;
    }
}

final class Registration
{
    /** @var array<string, string> */
    private array $data = [];

    public function fill(Form $form): void
    {
        $this->data = $form->fields();
    }

    public function check(): void
    {
        error_log($this->data['city']);
        error_log($this->data['password']); // error: leak.log
    }
}

final class Parameters
{
    private string $provider = '';

    /** @param array<string, string> $values */
    public function read(array $values): void
    {
        foreach ($values as $name => $value) {
            if ('provider' === $name) {
                $this->provider = $value;
            }
        }
        error_log($this->provider);
    }

    public function grant(Request $request): void
    {
        $this->read(['provider' => (string) $request->request->get('provider'), 'password' => (string) $request->request->get('password')]);
    }

    /** @param array<string, string> $values */
    public function only(array $values): void
    {
        foreach ($values as $value) {
            error_log($value); // error: leak.log
        }
    }

    public function change(Request $request): void
    {
        $this->only(['password' => (string) $request->request->get('password')]);
    }
}
