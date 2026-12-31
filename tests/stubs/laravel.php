<?php

declare(strict_types=1);

// The part of Laravel that the examples use, as its current versions need a later PHP

namespace Illuminate\Contracts\Database\Query {
    interface Builder {}
}

namespace Illuminate\Contracts\Routing {
    interface ResponseFactory
    {
        public function make($content = '', $status = 200, array $headers = []);
        public function json($data = [], $status = 200, array $headers = [], $options = 0);
        public function download($file, $name = null);
    }
}

namespace Illuminate\Http {
    /**
     * @method array validate(array $rules)
     */
    class Request extends \Symfony\Component\HttpFoundation\Request
    {
        protected $content;

        public function input($key = null, $default = null)
        {
            return $default;
        }
        /** @return array */
        public function all($keys = null)
        {
            return [];
        }
        /** @return \Illuminate\Support\Stringable */
        public function string($key, $default = null)
        {
            return new \Illuminate\Support\Stringable();
        }
        public function integer($key, $default = 0): int
        {
            return $default;
        }
        public function ip()
        {
            return '';
        }
        public function __get($key)
        {
            return $this->input($key);
        }
    }
}

namespace Illuminate\Foundation\Http {
    class FormRequest extends \Illuminate\Http\Request
    {
        /** @return \Illuminate\Support\ValidatedInput */
        public function safe()
        {
            return new \Illuminate\Support\ValidatedInput();
        }
        public function validated($key = null, $default = null)
        {
            return $default;
        }
    }
}

namespace Illuminate\Support {
    class Stringable
    {
        /** @return static */
        public function trim()
        {
            return $this;
        }
        public function toString()
        {
            return '';
        }
        public function __toString(): string
        {
            return '';
        }
    }
    class ValidatedInput
    {
        public function input($key = null, $default = null)
        {
            return $default;
        }
    }
}

namespace Illuminate\Support\Facades {
    abstract class Facade
    {
        public static function __callStatic($method, $arguments)
        {
            return null;
        }
    }
    /**
     * @method static \Illuminate\Database\Query\Builder table(string $table)
     * @method static array select(string $query, array $bindings = [])
     * @method static string escape($value)
     */
    class DB extends Facade {}
    /**
     * @method static \Illuminate\Routing\Route get(string $uri, array|string|callable|null $action = null)
     * @method static \Illuminate\Routing\Route match(array|string $methods, string $uri, array|string|callable|null $action = null)
     * @method static mixed resource(string $name, string $controller)
     * @method static \Illuminate\Routing\RouteRegistrar middleware(string $middleware)
     * @method static \Illuminate\Routing\RouteRegistrar controller(string $controller)
     */
    class Route extends Facade {}
    /**
     * @method static mixed input(string|null $key = null, mixed $default = null)
     */
    class Request extends Facade {}
    /**
     * @method static mixed get(string $url, array|string|null $query = null)
     */
    class Http extends Facade {}
    /**
     * @method static mixed run(array|string|null $command = null)
     */
    class Process extends Facade {}
    /**
     * @method static string get(string $path)
     */
    class File extends Facade {}
    /**
     * @method static string|null get(string $path)
     */
    class Storage extends Facade {}
    /**
     * @method static string render(string $string, array $data = [])
     */
    class Blade extends Facade {}
}

namespace Illuminate\Database\Query {
    class Builder implements \Illuminate\Contracts\Database\Query\Builder
    {
        /** @return $this */
        public function where($column, $operator = null, $value = null)
        {
            return $this;
        }
        /** @return $this */
        public function whereRaw($sql, $bindings = [])
        {
            return $this;
        }
        /** @return $this */
        public function orderByRaw($sql, $bindings = [])
        {
            return $this;
        }
    }
}

namespace Illuminate\Database\Eloquent {
    class Builder implements \Illuminate\Contracts\Database\Query\Builder {}
    abstract class Model
    {
        public static function __callStatic($method, $parameters)
        {
            return null;
        }
    }
}

namespace Illuminate\Routing {
    /**
     * @method \Illuminate\Routing\Route get(string $uri, array|string|callable|null $action = null)
     */
    class RouteRegistrar
    {
        public function group($callback)
        {
            return $this;
        }
    }
    class Route
    {
        /** @return $this */
        public function name($name)
        {
            return $this;
        }
        /** @return $this */
        public function where($name, $expression = null)
        {
            return $this;
        }
        /** @return $this */
        public function whereNumber($parameters)
        {
            return $this;
        }
    }
    class Redirector
    {
        public function away($path)
        {
            return null;
        }
    }
}

namespace {
    /**
     * @return ($key is null ? \Illuminate\Http\Request : mixed)
     */
    function request($key = null, $default = null)
    {
        return $default;
    }
    /**
     * @return ($to is null ? \Illuminate\Routing\Redirector : mixed)
     */
    function redirect($to = null)
    {
        return null;
    }
    /**
     * @return ($content is null ? \Illuminate\Contracts\Routing\ResponseFactory : mixed)
     */
    function response($content = null, $status = 200)
    {
        return null;
    }
    function abort_if($boolean, $code) {}
    function abort_unless($boolean, $code) {}
    function throw_unless($condition, $exception) {}
    function e($value)
    {
        return '';
    }
}
