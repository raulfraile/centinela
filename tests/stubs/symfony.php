<?php

declare(strict_types=1);

// The part of Symfony that the examples use, as its current versions need a later PHP

namespace Symfony\Component\HttpFoundation {
    class ParameterBag
    {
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
        public function get(string $key, $default = null)
        {
            return $default;
        }
    }
    class HeaderBag
    {
        public function get(string $key, ?string $default = null): ?string
        {
            return $default;
        }
    }
    class Request
    {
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
