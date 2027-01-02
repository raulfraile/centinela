# Changelog

## 0.3.2 - 2027-01-02

- Fixed: these problems were not reported:
  - HTML after `header('Content-Type: '.$type)` with a type that the user chooses, and the same in the headers of a
    `Response`
  - A value checked with a pattern that accepts almost anything, such as `/^[[:print:]]+$/` or `/^\N+$/`
  - SQL without quotes after a text with an escaped quote, such as `'it\'s'`
  - A cookie with `'samesite' => ''`
  - `unserialize()` with `'allowed_classes' => $flag`, when `$flag` is a boolean
  - An initialization vector that is always the same, when the cipher may be ECB or another one
- Fewer false alarms: forms with `'method' => 'get'` in lowercase

## 0.3.1 - 2027-01-01

- Faster, with the same results: following the data between functions takes between 5 and 8 times less in the largest
  project tried. That part runs every time, also when PHPStan has the rest in its cache

## 0.3.0 - 2027-01-01

- New: secrets and private data that end in logs, exceptions, debugging output or other services (`centinela.leak.*`), with
  `#[SensitiveParameter]`, `@centinela-secret` and `@centinela-private`
- New: tokens, passwords and keys made with `rand()`, `uniqid()` or the time (`centinela.weakRandom`)
- New options `names` and `hashes`, and new rules `leak`, `leakUrl` (disabled) and `weakRandom`
- Reading an unknown key of an array is followed better between functions

## 0.2.1 - 2026-12-31

- Fixed: functions of the project with the name of a helper of Laravel, such as `e()`, were taken for it in projects
  without Laravel, and that could hide a problem

## 0.2.0 - 2026-12-31

- First support of Laravel: routes, requests, database, Eloquent, HTTP client, processes, files, responses and Blade
- The checks in `abort_if()`, `abort_unless()`, `throw_if()` and `throw_unless()` of Laravel count
- New option `textOnly`, for functions where an array is harmless
- Fewer false alarms: the name in `File::move()` of Symfony, that loses its directories

## 0.1.1 - 2026-12-31

- Fixed: the analysis stopped with an error in code with the partial calls of PHP 8.6, such as `trim(?)`
- Input is followed through the pipe operator, `|>`
- New option `checks`, for functions of the project that return `true` if a value is valid
- Fewer false alarms: groups of `preg_match()`, `$_SERVER[$name]`, data inside of signed tokens, and
  `unserialize(serialize($object))`
- `HttpUtils::createRedirectResponse()` of Symfony

## 0.1.0 - 2026-12-31

- New PHPStan extension that finds security problems, for PHP 7.4 or later and PHPStan 2.1 or later
- Taint analysis: it follows the input of the users through functions, properties, arrays and closures until it reaches
  SQL, HTML, a command, a path, a URL and other dangerous places, and shows the path in the error
- Support for PHP, Symfony and Doctrine. Each project can add its own functions
- Rules for functions that are used in an unsafe way: TLS, encryption, `unserialize()`, XML, passwords, cookies, CSRF,
  signatures and archives
