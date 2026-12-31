<?php

declare(strict_types=1);

// The part of Symfony that the examples use, as its current versions need a later PHP

namespace Symfony\Component\HttpFoundation {
    class ParameterBag
    {
        public function keys(): array
        {
            return [];
        }

        public function get(string $key, $default = null)
        {
            return $default;
        }
        public function all(): array
        {
            return [];
        }
        public function getString(string $key, string $default = ''): string
        {
            return $default;
        }
        public function getInt(string $key, int $default = 0): int
        {
            return $default;
        }
    }
    class InputBag extends ParameterBag
    {
        public function filter(string $key, $default = null, int $filter = FILTER_DEFAULT, $options = [])
        {
            return $default;
        }

        public function get(string $key, $default = null)
        {
            return $default;
        }
    }
    class HeaderBag
    {
        public function keys(): array
        {
            return [];
        }

        public function get(string $key, ?string $default = null): ?string
        {
            return $default;
        }
    }
    class Request
    {
        public function getHost(): string
        {
            return '';
        }

        public function getSchemeAndHttpHost(): string
        {
            return '';
        }

        /** @var InputBag */
        public $query;
        /** @var InputBag */
        public $request;
        /** @var ParameterBag */
        public $attributes;
        /** @var HeaderBag */
        public $headers;
        public function getContent(): string
        {
            return '';
        }
        public function getMethod(): string
        {
            return '';
        }
    }
    class Response
    {
        public function __construct(?string $content = '', int $status = 200, array $headers = []) {}
        public function setContent(?string $content)
        {
            return $this;
        }
    }
    class JsonResponse extends Response
    {
        public function __construct($data = null, int $status = 200, array $headers = []) {}
    }
    class RedirectResponse extends Response
    {
        public function __construct(string $url, int $status = 302, array $headers = []) {}
    }
    class Cookie
    {
        public static function create(string $name, ?string $value = null, $expire = 0, ?string $path = '/', ?string $domain = null, ?bool $secure = null, bool $httpOnly = true, bool $raw = false, ?string $sameSite = 'lax'): self
        {
            return new self($name);
        }
        public function __construct(string $name, ?string $value = null, $expire = 0, ?string $path = '/', ?string $domain = null, ?bool $secure = null, bool $httpOnly = true, bool $raw = false, ?string $sameSite = 'lax') {}
        public function withSecure(bool $secure = true): self
        {
            return $this;
        }
        public function withHttpOnly(bool $httpOnly = true): self
        {
            return $this;
        }
    }
}

namespace Symfony\Component\Routing\Attribute {
    #[\Attribute]
    class Route {}
}

namespace Symfony\Component\HttpKernel\Attribute {
    #[\Attribute]
    class MapQueryParameter {}
    #[\Attribute]
    class MapRequestPayload {}
}

namespace Symfony\Component\Process {
    class Process
    {
        public function __construct(array $command) {}
        public static function fromShellCommandline(string $command): self
        {
            return new self([]);
        }
    }
}

namespace Symfony\Contracts\HttpClient {
    interface HttpClientInterface
    {
        public function request(string $method, string $url, array $options = []): object;
        public function withOptions(array $options): self;
    }
}

namespace Symfony\Component\HttpClient {
    class HttpClient
    {
        public static function create(array $defaultOptions = [], int $maxHostConnections = 6): \Symfony\Contracts\HttpClient\HttpClientInterface
        {
            throw new \Exception();
        }
    }
}

namespace Symfony\Component\OptionsResolver {
    class OptionsResolver
    {
        public function setDefaults(array $defaults)
        {
            return $this;
        }
        public function setDefault(string $option, $value)
        {
            return $this;
        }
    }
}

namespace Symfony\Component\Form {
    interface FormFactoryInterface
    {
        public function create(string $type, $data = null, array $options = []): object;
    }
}

namespace Doctrine\DBAL {
    class Connection
    {
        public function createSavepoint(string $sql): void {}

        public function rollbackSavepoint(string $sql): void {}

        public function iterateAssociativeIndexed(string $sql): void {}

        public function executeQuery(string $sql, array $params = []): object
        {
            return $this;
        }
        public function quote(string $value): string
        {
            return '';
        }
    }
}

namespace Doctrine\ORM {
    class QueryBuilder
    {
        public function from(string $from, string $alias, ?string $indexBy = null): self
        {
            return $this;
        }

        public function set(string $key, $value): self
        {
            return $this;
        }

        public function add(string $name, $part): self
        {
            return $this;
        }

        public function where(...$predicates): self
        {
            return $this;
        }
        public function orderBy($sort, ?string $order = null): self
        {
            return $this;
        }
        public function setParameter($key, $value): self
        {
            return $this;
        }
    }
}

namespace Doctrine\ORM {
    class EntityRepository
    {
        public function createQueryBuilder(string $alias, ?string $indexBy = null): QueryBuilder
        {
            return new QueryBuilder();
        }
    }

    class Query
    {
        public function setDQL(string $dqlQuery): self
        {
            return $this;
        }
    }
}

namespace Doctrine\DBAL\Query {
    class QueryBuilder
    {
        public function update(string $table): self
        {
            return $this;
        }

        public function set(string $key, string $value): self
        {
            return $this;
        }

        public function values(array $values): self
        {
            return $this;
        }

        public function with(string $name, string $part, ?array $columns = null): self
        {
            return $this;
        }

        public function leftJoin(string $fromAlias, string $join, string $alias, ?string $condition = null): self
        {
            return $this;
        }

        public function createNamedParameter($value): string
        {
            return ':a';
        }
    }
}

namespace Symfony\Component\Filesystem {
    class Filesystem
    {
        public function chmod($files, int $mode): void {}
    }
}

namespace Symfony\Component\Security\Http {
    class HttpUtils
    {
        public function createRedirectResponse(\Symfony\Component\HttpFoundation\Request $request, string $path, int $status = 302): \Symfony\Component\HttpFoundation\RedirectResponse
        {
            return new \Symfony\Component\HttpFoundation\RedirectResponse($path, $status);
        }
    }
}

namespace Psr\Log {
    interface LoggerInterface
    {
        public function info($message, array $context = []);
        public function log($level, $message, array $context = []);
    }
}

namespace Symfony\Component\Security\Core\User {
    interface PasswordAuthenticatedUserInterface
    {
        public function getPassword(): ?string;
    }
}
