# Changelog

## 0.1.0 - 2026-12-31

- New PHPStan extension that finds security problems, for PHP 7.4 or later and PHPStan 2.1 or later
- Taint analysis: it follows the input of the users through functions, properties, arrays and closures until it reaches
  SQL, HTML, a command, a path, a URL and other dangerous places, and shows the path in the error
- Support for PHP, Symfony and Doctrine. Each project can add its own functions
- Rules for functions that are used in an unsafe way: TLS, encryption, `unserialize()`, XML, passwords, cookies, CSRF,
  signatures and archives
