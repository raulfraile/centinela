<p align="center">
  <img src="doc/images/logo.svg" width="128" height="128" alt="">
</p>

<h1 align="center">Centinela</h1>

A [PHPStan](https://phpstan.org) extension that finds security problems in PHP, Symfony and Laravel code. It follows the
input of the users from one function to another, until it reaches a dangerous place such as an SQL query.

```php
final class UserController
{
    public function show(Request $request): Response
    {
        $this->users->find($request->query->get('id'));
        // ...
    }
}

final class UserRepository
{
    public function find(string $id): array
    {
        return $this->connection->fetchAssociative("SELECT * FROM user WHERE id = $id");
    }
}
```

```
 5    Possible SQL injection: Request::$query['id'] reaches Connection::fetchAssociative().
      🪪  centinela.taint.sql
      💡  Path: Request::$query (UserController.php:5) → UserRepository::find() (UserController.php:5)
          → Connection::fetchAssociative() (UserRepository.php:5)
      💡  Use a prepared statement and pass the value as a parameter. CWE-89
```

> [!NOTE]
> This is a new project. An analysis without errors does not mean that the code is safe: see [what it does not
> find](#what-it-does-not-find).

## Installation

It needs PHP 7.4 or later, and PHPStan 2.1 or later:

```bash
composer require --dev raulfraile/centinela
```

With [phpstan/extension-installer](https://github.com/phpstan/extension-installer) there is nothing else to do. Without
it, add this to `phpstan.neon`:

```neon
includes:
    - vendor/raulfraile/centinela/extension.neon
```

It works with any level of PHPStan. Analyse the whole project at once: with only some files, PHPStan cannot follow what
happens in the others.

## What it finds

Input that reaches a dangerous place:

| Identifier | Problem |
|---|---|
| `centinela.taint.sql` | SQL injection, with PDO, mysqli, SQLite3, PostgreSQL, Doctrine and Laravel |
| `centinela.taint.html` | Cross-site scripting, in `echo` or in a `Response` |
| `centinela.taint.shell` | Command injection |
| `centinela.taint.path` | Path traversal |
| `centinela.taint.include` | File inclusion |
| `centinela.taint.url` | Server-side request forgery |
| `centinela.taint.redirect` | Open redirect |
| `centinela.taint.unserialize` | Object injection |
| `centinela.taint.callable`, `centinela.taint.eval` | Code injection |
| `centinela.taint.ldap`, `centinela.taint.xpath`, `centinela.taint.template` | LDAP, XPath and template injection |
| `centinela.archive` | Names of ZIP or Phar entries that can write outside of the directory |

Functions that are used in an unsafe way, with or without input:

| Identifier | Problem |
|---|---|
| `centinela.tlsVerification` | Connections that do not verify the certificate, with curl, streams or HttpClient |
| `centinela.weakCipher`, `centinela.staticIv` | Weak encryption, or always with the same initialization vector |
| `centinela.unserialize` | `unserialize()` without `allowed_classes` |
| `centinela.xxe` | XML parsers that can read files of the server |
| `centinela.timing` | Signatures compared with `===`, and not with `hash_equals()` |
| `centinela.passwordHash` | Passwords with `md5()`, `sha1()` or `hash()` |
| `centinela.cookie` | Cookies without `Secure`, `HttpOnly` or `SameSite` |
| `centinela.csrfDisabled` | Symfony forms without protection against CSRF |

Secrets that can be seen, and tokens that can be guessed:

| Identifier | Problem |
|---|---|
| `centinela.leak.log` | A password, a key or private data in a log |
| `centinela.leak.exception` | The same, in the message of an exception |
| `centinela.leak.output` | The same, in `var_dump()`, `print_r()`, `dd()`... |
| `centinela.leak.api` | Private data in the body of a request to another service |
| `centinela.leak.url` | A secret in the address of a request. Disabled by default, as some services only accept their key there |
| `centinela.weakRandom` | A token, a password or a key made with `rand()`, `uniqid()` or the time |

It knows that a value is secret by `#[SensitiveParameter]`, by the name of a field of the input or of an environment
variable, such as `password` or `API_KEY`, and by its own annotations. Only you know which data is private:

```php
/** @centinela-private */
private float $weight;
```

See [Secrets and private data](doc/configuration.md#secrets-and-private-data).

## Laravel

It knows the requests, the query builder, Eloquent, the HTTP client, processes, files, responses and Blade. The
parameters of the routes are input too, if the routes are analysed. Most projects only have `app` in their paths, so add
them:

```neon
parameters:
    paths:
        - app
        - routes
```

A requirement such as `->whereNumber('id')` or `->where('name', '[a-z]+')` makes the parameter safe. It works without
[Larastan](https://github.com/larastan/larastan), but with it PHPStan knows more types, and Centinela finds more.

## How it avoids false alarms

- It follows the code in order: `$id = (int) $id;` makes `$id` safe from there on, and not before.
- Each call is separate: if one caller of a function gives it input, the others are not affected.
- It knows each key of an array: in `['id' => 1, 'name' => $_GET['name']]`, only `name` is dangerous.
- It uses the types of PHPStan: a number or an enum cannot carry an injection.
- A function only makes a value safe for its own use: `htmlspecialchars()` does not help in a command.
- It understands the usual checks: `in_array()`, `preg_match('/^[a-z]+$/')`, `realpath()` with a prefix,
  `$name === basename($name)`...
- An escaped value is safe in `"id = '$id'"`, but not in `"id = $id"`.

## Configuration

A project can add its own sources, dangerous functions and sanitizers, and disable rules. See
[Configuration](doc/configuration.md).

To ignore one error, use its identifier:

```php
$this->connection->executeQuery($sql); // @phpstan-ignore centinela.taint.sql (the name comes from a fixed list)
```

## What it does not find

- Input that goes through templates, such as Twig with `|raw`, sessions, databases or caches.
- Input that goes through functions of other packages that are not in the [configuration](config).
- Files that share variables with `include`.
- Routes of Symfony that are not in `#[Route]` attributes.
- In Laravel, the parameters of the routes that are added to `$router` in a loop or with a computed action, and Blade files.
- In Laravel without Larastan, queries that start in a model and are kept in a variable: `$query = User::where(...)`.
- Secrets that only have a telling name in a variable or a property. Use `#[SensitiveParameter]` or an annotation.
- Private data in the request of a client that is not in the configuration, or as a whole object in a log.
- What depends on the meaning of the code, such as missing permissions.

And it may give false alarms with:

- Requirements of the routes of Laravel for a whole group, or in `Route::pattern()`. They are not read.
- Properties. They are followed by class, and not by object: if one `User` has input in its name, all of them do.
- Checks in other functions, such as `$this->assertAllowed($url)`. Declare them as
  [validators or checks](doc/configuration.md#validators).

## Other tools

- [Psalm](https://psalm.dev/docs/security_analysis/) has its own taint analysis.
- [spaze/phpstan-disallowed-calls](https://github.com/spaze/phpstan-disallowed-calls) forbids functions, and works well
  together with this extension.

## License

[MIT](LICENSE)
