# Configuration

Everything is under `centinela`, in the `phpstan.neon` of the project. What you write is added to the
[configuration that comes with the extension](../config).

Functions are written as `name()`, methods as `Class::name()` and properties as `Class::$name`. A method of an interface
or a parent class is enough for all its children. The positions of the arguments start at 0.

## Kinds of danger

`sql`, `html`, `shell`, `path`, `include`, `url`, `redirect`, `unserialize`, `callable`, `eval`, `ldap`, `xpath`,
`template` and `archive`. There are also:

- `input`, only in sources: everything that a user can write
- `all`, only in sanitizers, validators and checks: everything
- `sqlBetweenQuotes`, only in sanitizers: the value is safe in SQL, but only between quotes

## Sources

Functions, methods, properties and variables whose value comes from outside:

```neon
parameters:
    centinela:
        sources:
            'App\Queue\Message::getBody()': input
```

## Sinks

Arguments where input is dangerous. `'*'` is any argument:

```neon
parameters:
    centinela:
        sinks:
            'App\Database::run()': {0: sql}
            'App\Mail\Mailer::send()': {1: html, 2: [path, url]}
```

## Sanitizers

Functions whose result is safe, and for what:

```neon
parameters:
    centinela:
        sanitizers:
            'App\Html::clean()': html
```

The value is the first argument. If it is another one, add it to `passes`.

## Validators

Functions that throw an exception if an argument is not valid, and for what it is safe after them:

```neon
parameters:
    centinela:
        validators:
            'App\Http\Hosts::assertAllowed()': {0: url}
```

## Checks

The same, for functions that return `true` if an argument is valid:

```neon
parameters:
    centinela:
        checks:
            'App\Http\Hosts::isAllowed()': {0: [url, redirect]}
```

```php
if (!$this->hosts->isAllowed($url)) {
    return null;
}
$this->client->request('GET', $url); // here it is safe
```

## Secrets and private data

`@centinela-secret` marks what nobody may see, such as a key. `@centinela-private` marks personal data, that may not go
to other services either. They work on properties, on parameters and on methods, for what they return:

```php
/** @centinela-private */
private string $diagnosis;

/** @centinela-secret */
public function apiKey(): string

/**
 * @centinela-private $iban
 */
public function transfer(string $iban, int $amount): void
```

In the configuration, `secret` and `private` are kinds for sources and sanitizers. `log`, `exception`, `output`, `address`
and `api` are the places, for sinks:

```neon
parameters:
    centinela:
        sources:
            'Vendor\Vault::read()': secret
        sinks:
            'App\Audit::write()': {0: log}
            'App\Ai\Client::ask()': {0: api}
        sanitizers:
            'App\Iban::mask()': [secret, private]
        names:
            - 'App\Settings::get()' # the first argument says what it returns, as in getenv('API_KEY')
```

Checks and validators do not change it: a valid password is still secret. Hashes, lengths and comparisons are not secret.

For random numbers, `weakRandom` is a kind for sources, and also for sinks that need a value that nobody can guess.

## Functions of other packages

The functions of the project are analysed. For the ones of other packages, the extension supposes that the result does
not contain the input. To follow it, write the arguments that end in the result (`'*'` for all, and `this` for the
object), or in other arguments by reference:

```neon
parameters:
    centinela:
        passes:
            'Vendor\Text::shorten()': [0]
            'Vendor\Text::toString()': [this]
        writes:
            'Vendor\parse()': {1: [0]} # parse($text, &$result)
        reads:
            - 'Vendor\Bag::get()' # the element of the object whose key is the first argument
        textOnly:
            - 'Vendor\respond()' # an array is harmless in its arguments, as it becomes JSON
```

## Rules

All the rules are enabled, except `leakUrl`. To change it:

```neon
parameters:
    centinela:
        rules:
            taint: false # all the rules about input, "archive" and "timing"
            leak: false
            leakUrl: true # secrets in the address of a request
            weakRandom: false
            tlsVerification: false
            cipher: false
            unserialize: false
            xxe: false
            passwordHash: false
            cookie: false
            csrfDisabled: false
```
