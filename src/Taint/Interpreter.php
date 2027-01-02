<?php

declare(strict_types=1);

namespace Centinela\Taint;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Scalar;
use PhpParser\Node\Stmt;

/**
 * Walks the body of a function in order, keeping what each variable carries, and writes its summary.
 */
final class Interpreter
{
    private const FILES = Kind::PATH | Kind::ARCHIVE | Kind::INCLUDE;
    private const MAX_ITERATIONS = 4;
    private const MAX_CLOSURES = 4;

    /** What a value no longer carries after each filter of filter_var(). URLs, emails and domains may have anything. */
    private const FILTERS = [
        FILTER_VALIDATE_INT => Kind::INPUT,
        FILTER_VALIDATE_BOOLEAN => Kind::INPUT,
        FILTER_VALIDATE_FLOAT => Kind::INPUT,
        FILTER_VALIDATE_MAC => Kind::INPUT,
        FILTER_VALIDATE_IP => Kind::INPUT & ~Kind::URL, // it can be an internal address
        FILTER_SANITIZE_NUMBER_INT => Kind::INPUT,
        FILTER_SANITIZE_NUMBER_FLOAT => Kind::INPUT,
        FILTER_SANITIZE_SPECIAL_CHARS => Kind::HTML,
        FILTER_SANITIZE_FULL_SPECIAL_CHARS => Kind::HTML,
        FILTER_SANITIZE_ADD_SLASHES => Kind::SQL,
    ];

    /** Functions whose result has the same keys as their arguments */
    private const KEEP_KEYS = [
        'array_merge()' => true, 'array_replace()' => true, 'array_filter()' => true, 'array_intersect_key()' => true,
        'array_diff_key()' => true, 'array_map()' => true, 'array_change_key_case()' => true,
    ];

    /** Functions that call their first or second argument with the elements of the others */
    private const HIGHER_ORDER = [
        'array_map()' => 0, 'array_filter()' => 1, 'array_walk()' => 1, 'array_reduce()' => 1, 'usort()' => 1,
        'uasort()' => 1, 'preg_replace_callback()' => 1, 'call_user_func()' => 0, 'call_user_func_array()' => 0,
    ];

    /** Functions of Laravel that only return if their condition has this value */
    private const GUARDS = ['abort_if()' => false, 'abort_unless()' => true, 'throw_if()' => false, 'throw_unless()' => true];

    /** Keys of $_FILES that PHP writes */
    private const SAFE_FILE_KEYS = ['tmp_name' => true, 'size' => true, 'error' => true];

    private Specification $specification;
    private Facts $facts;
    private Summary $summary;
    private string $file;
    private string $name;

    /** @var array<int, string> names of the parameters by reference */
    private array $references = [];
    /** @var list<array{list<State>, list<State>}> states at each break and continue of the open loops */
    private array $loops = [];
    /** @var list<Taint> results of the open closures */
    private array $closureResults = [];
    /** @var array<string, Expr\Closure|Expr\ArrowFunction> */
    private array $closures = [];

    public function __construct(Specification $specification, Facts $facts, string $function, string $file, ?string $name = null)
    {
        $this->specification = $specification;
        $this->facts = $facts;
        $this->file = $file;
        $this->name = $name ?? $function;
        $this->summary = new Summary($function, $file);
    }

    /**
     * @param array<Stmt>          $statements
     * @param array<Node\Param>    $parameters
     * @param array<string, Taint> $input      what the framework gives to the parameters, by name
     */
    public function run(array $statements, array $parameters = [], array $input = []): Summary
    {
        $state = new State();
        $references = [];
        foreach (array_values($parameters) as $position => $parameter) {
            if (!$parameter->var instanceof Expr\Variable || !is_string($parameter->var->name)) {
                continue;
            }
            $name = $parameter->var->name;
            $taint = Taint::from(new Origin(Origin::PARAMETER, (string) $position, Kind::ANY));
            $state->values[$name] = isset($input[$name]) ? $taint->union($input[$name]) : $taint;
            if ($parameter->byRef) {
                $references[$position] = $name;
            }
        }

        $this->references = $references;
        $this->execute($statements, $state);
        if (!$state->dead) {
            $this->leave($state);
        }

        return $this->summary;
    }

    /**
     * Notes down the parameters by reference, at each way out of the function.
     */
    private function leave(State $state): void
    {
        foreach ($this->references as $position => $name) {
            $this->summary->addResult((string) $position, $state->values[$name] ?? Taint::none());
        }
    }

    public function addProperty(string $property, Taint $taint): void
    {
        $this->summary->addProperty($property, $taint);
    }

    public function addSink(string $label, int $line, int $kinds, Taint $taint): void
    {
        $this->summary->addSink($line.$label, $label, $line, $kinds, $taint);
    }

    /**
     * @param array<Stmt> $statements
     */
    private function execute(array $statements, State $state): void
    {
        foreach ($statements as $statement) {
            if ($state->dead) {
                return;
            }
            $this->statement($statement, $state);
        }
    }

    private function statement(Stmt $node, State $state): void
    {
        if ($node instanceof Stmt\Expression) {
            $this->evaluate($node->expr, $state);
        } elseif ($node instanceof Stmt\Echo_) {
            foreach ($node->exprs as $expression) {
                $this->output($expression, $this->evaluate($expression, $state), 'echo', $state);
            }
        } elseif ($node instanceof Stmt\Return_) {
            $taint = null !== $node->expr ? $this->evaluate($node->expr, $state) : Taint::none();
            if (null !== $node->expr && [] === $this->closureResults && Names::isUnpredictable($this->summary->function)) {
                $this->sink($node->expr, 'the result of '.$this->name.'()', Kind::WEAK_RANDOM, $taint);
                $taint = $taint->remove(Kind::WEAK_RANDOM);
            }
            if ([] !== $this->closureResults) {
                $last = count($this->closureResults) - 1;
                $this->closureResults[$last] = $this->closureResults[$last]->union($taint);
            } else {
                $this->summary->addResult('r', $taint);
                $this->leave($state);
            }
            $state->dead = true;
        } elseif ($node instanceof Stmt\If_) {
            $this->ifStatement($node, $state);
        } elseif ($node instanceof Stmt\Foreach_) {
            $this->foreachStatement($node, $state);
        } elseif ($node instanceof Stmt\While_) {
            $this->loop($state, [$node->cond], $node->stmts, []);
        } elseif ($node instanceof Stmt\For_) {
            foreach ($node->init as $expression) {
                $this->evaluate($expression, $state);
            }
            $this->loop($state, $node->cond, $node->stmts, $node->loop);
        } elseif ($node instanceof Stmt\Do_) {
            $this->loop($state, [], $node->stmts, [$node->cond], $node->cond);
        } elseif ($node instanceof Stmt\Switch_) {
            $this->switchStatement($node, $state);
        } elseif ($node instanceof Stmt\TryCatch) {
            $this->tryStatement($node, $state);
        } elseif ($node instanceof Stmt\Break_ || $node instanceof Stmt\Continue_) {
            $level = $node->num instanceof Scalar\Int_ ? $node->num->value : 1;
            $loop = count($this->loops) - $level;
            if (isset($this->loops[$loop])) {
                $this->loops[$loop][$node instanceof Stmt\Break_ ? 0 : 1][] = clone $state;
            }
            $state->dead = true;
        } elseif ($node instanceof Stmt\Unset_) {
            foreach ($node->vars as $variable) {
                $this->assign($variable, Taint::none(), $state, false);
            }
        } elseif ($node instanceof Stmt\Static_) {
            foreach ($node->vars as $variable) {
                $this->assign($variable->var, Taint::none(), $state);
            }
        } elseif ($node instanceof Stmt\Namespace_ || $node instanceof Stmt\Declare_ || $node instanceof Stmt\Block) {
            $this->execute($node->stmts ?? [], $state);
        }
    }

    private function ifStatement(Stmt\If_ $node, State $state): void
    {
        $result = new State();
        $result->dead = true;

        $branches = [[$node->cond, $node->stmts]];
        foreach ($node->elseifs as $elseif) {
            $branches[] = [$elseif->cond, $elseif->stmts];
        }
        foreach ($branches as [$condition, $statements]) {
            $this->evaluate($condition, $state);
            $branch = clone $state;
            $this->assume($condition, true, $branch);
            $this->execute($statements, $branch);
            $result->join($branch);
            $this->assume($condition, false, $state);
        }
        if (null !== $node->else) {
            $this->execute($node->else->stmts, $state);
        }
        $result->join($state);

        $this->replace($state, $result);
    }

    private function foreachStatement(Stmt\Foreach_ $node, State $state): void
    {
        $subject = $this->evaluate($node->expr, $state);
        $keys = $this->facts->hasSafeKeys($node->expr) ? Taint::none() : $subject->read(Origin::KEYS);

        $this->loop($state, [], $node->stmts, [], null, function (State $body) use ($node, $subject, $keys): void {
            $this->assign($node->valueVar, $subject->read(null), $body);
            if (null !== $node->keyVar) {
                $this->assign($node->keyVar, $keys, $body);
            }
        });
    }

    /**
     * Repeats the body until nothing changes.
     *
     * @param array<Expr>                 $conditions the last one decides
     * @param array<Stmt>                 $statements
     * @param array<Expr>                 $after      expressions that run after the body
     * @param Expr|null                   $until      condition at the end of the body, whose body always runs once
     * @param (callable(State): void)|null $start      runs before the body
     */
    private function loop(State $state, array $conditions, array $statements, array $after, ?Expr $until = null, ?callable $start = null): void
    {
        $decisive = [] !== $conditions ? end($conditions) : null;
        $breaks = [];
        $exit = new State();
        for ($i = 0; $i < self::MAX_ITERATIONS; ++$i) {
            $before = $state->signature();

            foreach ($conditions as $condition) {
                $this->evaluate($condition, $state);
            }
            $exit = clone $state;
            $body = clone $state;
            if (null !== $decisive) {
                $this->assume($decisive, true, $body);
                $this->assume($decisive, false, $exit);
                if (self::isTrue($decisive)) {
                    $exit->dead = true;
                }
            }
            if (null !== $start) {
                $start($body);
            }

            $this->loops[] = [[], []];
            $this->execute($statements, $body);
            /** @var array{list<State>, list<State>} $jumps */
            $jumps = array_pop($this->loops);
            foreach ($jumps[1] as $continue) {
                $body->join($continue);
            }
            if (!$body->dead) {
                foreach ($after as $expression) {
                    $this->evaluate($expression, $body);
                }
            }
            $breaks = $jumps[0];
            if (null !== $until) {
                $exit = clone $body;
                $this->assume($until, false, $exit);
            }

            $state->join($body);
            if ($state->signature() === $before) {
                break;
            }
        }

        foreach ($breaks as $break) {
            $exit->join($break);
        }
        $this->replace($state, $exit);
    }

    private function switchStatement(Stmt\Switch_ $node, State $state): void
    {
        $this->evaluate($node->cond, $state);
        $this->loops[] = [[], []];
        $body = new State();
        $body->dead = true;
        $default = false;
        foreach ($node->cases as $case) {
            if (null === $case->cond) {
                $default = true;
            } else {
                $this->evaluate($case->cond, $state);
            }
            $body->join(clone $state);
            $this->execute($case->stmts, $body);
        }
        if (!$default) {
            $body->join($state);
        }
        /** @var array{list<State>, list<State>} $jumps */
        $jumps = array_pop($this->loops);
        foreach (array_merge($jumps[0], $jumps[1]) as $jump) {
            $body->join($jump);
        }

        $this->replace($state, $body);
    }

    private function tryStatement(Stmt\TryCatch $node, State $state): void
    {
        // An exception may come from any of the statements
        $thrown = clone $state;
        foreach ($node->stmts as $statement) {
            if ($state->dead) {
                break;
            }
            $this->statement($statement, $state);
            $thrown->join($state);
        }

        $result = clone $state;
        foreach ($node->catches as $catch) {
            $branch = clone $thrown;
            if (null !== $catch->var) {
                $this->assign($catch->var, Taint::none(), $branch);
            }
            $this->execute($catch->stmts, $branch);
            $result->join($branch);
        }

        if (null !== $node->finally) {
            $dead = $result->dead;
            if ($dead) {
                $result = $thrown;
            }
            $this->execute($node->finally->stmts, $result);
            $result->dead = $result->dead || $dead;
        }

        $this->replace($state, $result);
    }

    private function evaluate(Expr $node, State $state): Taint
    {
        $taint = $this->expression($node, $state);

        return $this->trim($node, $taint);
    }

    /**
     * Without what does not fit in the type of an expression.
     */
    private function trim(Expr $node, Taint $taint): Taint
    {
        if ($taint->isEmpty() || !$this->facts->isSafe($node)) {
            return $taint;
        }

        // A letter of a known text is also chosen at random: $letters[rand(0, 25)]
        return $taint->keep($this->facts->isFixed($node) ? Kind::RANDOM : Kind::NATURE);
    }

    private function expression(Expr $node, State $state): Taint
    {
        if ($node instanceof Scalar\InterpolatedString) {
            $taint = Taint::none();
            $before = '';
            foreach ($node->parts as $part) {
                if ($part instanceof Expr) {
                    $taint = $taint->union($this->afterText($this->evaluate($part, $state)->flat()->changed(), $before));
                } else {
                    $before .= $part->value;
                }
            }

            return $this->withPrefix(self::mixed($taint), $this->prefix($node));
        }
        if ($node instanceof Scalar || $node instanceof Expr\ConstFetch) {
            return Taint::none();
        }
        if ($node instanceof Expr\Variable) {
            if (!is_string($node->name)) {
                $this->evaluate($node->name, $state);

                return Taint::none();
            }

            return $state->values[$node->name] ?? $this->superglobal($node->name, $node);
        }
        if ($node instanceof Expr\ArrayDimFetch) {
            return $this->element($node, $state);
        }
        if ($node instanceof Expr\PropertyFetch || $node instanceof Expr\NullsafePropertyFetch || $node instanceof Expr\StaticPropertyFetch) {
            return $this->property($node, $state);
        }
        if ($node instanceof Expr\Assign || $node instanceof Expr\AssignRef) {
            if ($node->expr instanceof Expr\Closure || $node->expr instanceof Expr\ArrowFunction) {
                if ($node->var instanceof Expr\Variable && is_string($node->var->name)) {
                    $this->closures[$node->var->name] = $node->expr;
                }
            }
            $taint = $this->evaluate($node->expr, $state);
            $this->assign($node->var, $taint, $state);

            return $taint;
        }
        if ($node instanceof Expr\AssignOp) {
            return $this->assignOperation($node, $state);
        }
        if ($node instanceof Expr\BinaryOp) {
            return $this->operation($node, $state);
        }
        if ($node instanceof Expr\CallLike) {
            return $this->call($node, $state);
        }
        if ($node instanceof Expr\Array_) {
            return $this->arrayLiteral($node, $state);
        }
        if ($node instanceof Expr\Ternary) {
            $condition = $this->evaluate($node->cond, $state);
            $else = clone $state;
            $this->assume($node->cond, true, $state);
            $this->assume($node->cond, false, $else);
            $taint = null !== $node->if ? $this->evaluate($node->if, $state) : $condition;
            $taint = $taint->union($this->evaluate($node->else, $else));
            $state->join($else);

            return $taint;
        }
        if ($node instanceof Expr\Match_) {
            return $this->matchExpression($node, $state);
        }
        if ($node instanceof Expr\Cast) {
            $taint = $this->evaluate($node->expr, $state);

            return $node instanceof Expr\Cast\String_ || $node instanceof Expr\Cast\Array_ || $node instanceof Expr\Cast\Object_ ? $taint : ($node instanceof Expr\Cast\Bool_ ? Taint::none() : $taint->flat()->keep(Kind::NATURE));
        }
        if ($node instanceof Expr\ErrorSuppress || $node instanceof Expr\Clone_) {
            return $this->evaluate($node->expr, $state);
        }
        if ($node instanceof Expr\Print_) {
            $this->output($node->expr, $this->evaluate($node->expr, $state), 'print', $state);

            return Taint::none();
        }
        if ($node instanceof Expr\Exit_) {
            if (null !== $node->expr) {
                $this->output($node->expr, $this->evaluate($node->expr, $state), 'exit', $state);
            }
            $state->dead = true;

            return Taint::none();
        }
        if ($node instanceof Expr\Throw_) {
            $this->evaluate($node->expr, $state);
            $state->dead = true;

            return Taint::none();
        }
        if ($node instanceof Expr\Include_) {
            $this->sink($node, 'include', Kind::INCLUDE, $this->evaluate($node->expr, $state));

            return Taint::none();
        }
        if ($node instanceof Expr\Eval_) {
            $this->sink($node, 'eval', Kind::EVAL, $this->evaluate($node->expr, $state));

            return Taint::none();
        }
        if ($node instanceof Expr\ShellExec) {
            foreach ($node->parts as $part) {
                if ($part instanceof Expr) {
                    $this->sink($part, 'the backtick operator', Kind::SHELL, $this->evaluate($part, $state));
                }
            }

            return Taint::none();
        }
        if ($node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction) {
            $this->closure($node, [], $state);

            return Taint::none();
        }
        if ($node instanceof Expr\Yield_ || $node instanceof Expr\YieldFrom) {
            $value = $node instanceof Expr\Yield_ ? $node->value : $node->expr;
            if (null !== $value) {
                $taint = $this->evaluate($value, $state)->flat();
                if ([] === $this->closureResults) {
                    $this->summary->addResult('r', $taint);
                }
            }

            return Taint::none();
        }
        if ($node instanceof Expr\BooleanNot || $node instanceof Expr\UnaryMinus || $node instanceof Expr\UnaryPlus || $node instanceof Expr\BitwiseNot || $node instanceof Expr\Instanceof_ || $node instanceof Expr\Empty_) {
            $this->evaluate($node->expr, $state);
        }

        return Taint::none();
    }

    /**
     * Something made with several values cannot be guessed if one of them cannot.
     */
    private static function mixed(Taint $taint): Taint
    {
        foreach ($taint->origins() as $origin) {
            if (Origin::SOURCE === $origin->type && 0 !== ($origin->kinds & Kind::STRONG_RANDOM)) {
                return $taint->remove(Kind::WEAK_RANDOM | Kind::TIME);
            }
        }

        return $taint;
    }

    /**
     * The result of an operation with numbers. Only what is known here to be secret or random counts: following all the
     * numbers of a program from one function to another would take too long.
     */
    private static function calculated(Taint $left, Taint $right): Taint
    {
        return self::mixed($left->flat()->union($right->flat())->keep(Kind::NATURE)->changed()->map(static function (Origin $origin): Taint {
            return Origin::SOURCE === $origin->type ? Taint::from($origin) : Taint::none();
        }));
    }

    private function superglobal(string $name, Expr $node): Taint
    {
        $kinds = $this->specification->variable($name);

        return 0 === $kinds ? Taint::none() : $this->source('$'.$name, $kinds, $node);
    }

    private function source(string $label, int $kinds, Expr $node): Taint
    {
        return Taint::from(new Origin(Origin::SOURCE, $label, $kinds, [], [[$this->file, $node->getStartLine(), $label]]));
    }

    private function element(Expr\ArrayDimFetch $node, State $state): Taint
    {
        $subject = $this->evaluate($node->var, $state);
        if (null === $node->dim) {
            return $subject;
        }
        $index = $this->evaluate($node->dim, $state)->flat()->keep(Kind::RANDOM);
        $key = $this->constant($node->dim);
        if (null !== $key && $node->var instanceof Expr\Variable && ('_ENV' === $node->var->name || ('_SERVER' === $node->var->name && 0 !== strpos($key, 'HTTP_'))) && Names::isSecret($key)) {
            return $this->source('$'.$node->var->name."['".$key."']", Kind::SECRET, $node);
        }
        $taint = $subject->read($key);
        if ($taint->isEmpty()) {
            return $index; // $letters[rand(0, 25)]
        }

        return $taint->map(static function (Origin $origin) use ($key): Taint {
            if (null === $key) {
                // "$_SERVER[$name]" is nearly always a variable of the environment
                return Origin::SOURCE === $origin->type && '$_SERVER' === $origin->id && [] === $origin->path ? Taint::none() : Taint::from($origin);
            }
            if (Origin::SOURCE === $origin->type && '$_FILES' === $origin->id && isset(self::SAFE_FILE_KEYS[$key])) {
                return Taint::none();
            }

            return $origin->isHarmless() ? Taint::none() : Taint::from($origin);
        })->union($index);
    }

    /**
     * @param Expr\PropertyFetch|Expr\NullsafePropertyFetch|Expr\StaticPropertyFetch $node
     */
    private function property(Expr $node, State $state): Taint
    {
        $object = Taint::none();
        if (!$node instanceof Expr\StaticPropertyFetch) {
            $object = $this->evaluate($node->var, $state);
        }

        $name = self::propertyKey($node);
        if (null !== $name && isset($state->values[$name])) {
            return $state->values[$name];
        }

        $property = $this->facts->property($node);
        if (null === $property) {
            // An object without a known class, such as the one of json_decode()
            return $node->name instanceof Node\Identifier && !$node instanceof Expr\StaticPropertyFetch ? $object->read($node->name->name) : Taint::none();
        }

        $source = $this->facts->propertySource($node);
        if (0 !== $source) {
            return $this->source(substr((string) strrchr('\\'.$property, '\\'), 1), $source, $node);
        }

        return Taint::from(new Origin(Origin::PROPERTY, $property, Kind::ANY));
    }

    private function assignOperation(Expr\AssignOp $node, State $state): Taint
    {
        $before = $this->evaluate($node->var, $state);
        if ($node instanceof Expr\AssignOp\Coalesce) {
            $branch = clone $state;
            $taint = $before->union($this->evaluate($node->expr, $branch));
            $state->join($branch);
        } else {
            $taint = $this->evaluate($node->expr, $state);
            if ($node instanceof Expr\AssignOp\Concat) {
                $taint = self::mixed($before->flat()->changed()->union($taint->flat()->changed()));
            } elseif ($node instanceof Expr\AssignOp\Plus) {
                $taint = $before->union($taint);
            } else {
                $taint = self::calculated($before, $taint);
            }
        }
        $this->assign($node->var, $taint, $state);

        return $taint;
    }

    private function operation(Expr\BinaryOp $node, State $state): Taint
    {
        $left = $this->evaluate($node->left, $state);
        if ($node instanceof Expr\BinaryOp\Pipe) {
            return $this->pipe($node, $left, $state);
        }

        $and = $node instanceof Expr\BinaryOp\BooleanAnd || $node instanceof Expr\BinaryOp\LogicalAnd;
        if ($and || $node instanceof Expr\BinaryOp\BooleanOr || $node instanceof Expr\BinaryOp\LogicalOr) {
            // The right side may not run
            $branch = clone $state;
            $this->assume($node->left, $and, $branch);
            $this->evaluate($node->right, $branch);
            $this->assume($node->left, !$and, $state);
            $state->join($branch);

            return Taint::none();
        }
        if ($node instanceof Expr\BinaryOp\Coalesce) {
            $branch = clone $state;
            $right = $this->evaluate($node->right, $branch);
            $state->join($branch);

            return $left->union($right);
        }

        $right = $this->evaluate($node->right, $state);
        if ($node instanceof Expr\BinaryOp\Concat) {
            return $this->withPrefix(self::mixed($left->flat()->changed()->union($this->afterText($right->flat()->changed(), $this->text($node->left)))), $this->prefix($node));
        }

        if ($node instanceof Expr\BinaryOp\Identical || $node instanceof Expr\BinaryOp\NotIdentical || $node instanceof Expr\BinaryOp\Equal || $node instanceof Expr\BinaryOp\NotEqual) {
            if (null === $this->constant($node->left) && null === $this->constant($node->right) && null === self::literal($node->left) && null === self::literal($node->right)) {
                $this->comparison($node, $left->union($right));
            }

            return Taint::none();
        }

        // The union of two arrays, unless one of them is a number
        if ($node instanceof Expr\BinaryOp\Plus && !$this->isNumber($node->left) && !$this->isNumber($node->right)) {
            return $left->union($right);
        }
        $isArithmetic = $node instanceof Expr\BinaryOp\Plus || $node instanceof Expr\BinaryOp\Minus || $node instanceof Expr\BinaryOp\Mul || $node instanceof Expr\BinaryOp\Div || $node instanceof Expr\BinaryOp\Mod || $node instanceof Expr\BinaryOp\BitwiseXor;

        return $isArithmetic ? self::calculated($left, $right) : Taint::none();
    }

    private function pipe(Expr\BinaryOp\Pipe $node, Taint $value, State $state): Taint
    {
        $function = $node->right;
        if ($function instanceof Expr\Variable && is_string($function->name)) {
            $function = $this->closures[$function->name] ?? $function;
        }

        if ($function instanceof Expr\CallLike) {
            $result = $this->call($function, $state, $value);
        } elseif ($function instanceof Expr\Closure || $function instanceof Expr\ArrowFunction) {
            $result = $this->closure($function, [$value], $state);
        } else {
            $this->sink($node->right, 'a dynamic function call', Kind::CALLABLE, $this->evaluate($node->right, $state));
            $result = Taint::none();
        }

        return $this->trim($node, $result);
    }

    /**
     * Only hashes that are computed here, or by a function that is called here: any parameter may be compared.
     */
    private function comparison(Expr\BinaryOp $node, Taint $taint): void
    {
        $this->sink($node, $node->getOperatorSigil(), Kind::MAC, $taint->flat()->map(static function (Origin $origin): Taint {
            return Origin::SOURCE === $origin->type || Origin::CALL === $origin->type ? Taint::from($origin) : Taint::none();
        }));
    }

    private function isNumber(Expr $node): bool
    {
        return $node instanceof Scalar\Int_ || $node instanceof Scalar\Float_ || $this->facts->isSafe($node);
    }

    private function arrayLiteral(Expr\Array_ $node, State $state): Taint
    {
        $taint = Taint::none();
        $next = 0;
        foreach ($node->items as $item) {
            $value = $this->evaluate($item->value, $state);
            if ($item->unpack) {
                $taint = $taint->union($value);
                continue;
            }
            if (null === $item->key) {
                $taint = $taint->write((string) $next++, $value);
                continue;
            }
            $this->evaluate($item->key, $state);
            $key = $this->constant($item->key);
            $this->unpredictable($item->value, $key, 'the key "'.$key.'"', $value);
            if (null !== $key && ctype_digit($key)) {
                $next = (int) $key + 1;
            }
            $taint = $taint->write($key, $value);
        }

        return $taint;
    }

    private function matchExpression(Expr\Match_ $node, State $state): Taint
    {
        $this->evaluate($node->cond, $state);
        $result = Taint::none();
        $end = new State();
        $end->dead = true;
        foreach ($node->arms as $arm) {
            $branch = clone $state;
            foreach ($arm->conds ?? [] as $condition) {
                $this->evaluate($condition, $branch);
                if (1 === count($arm->conds ?? [])) {
                    $this->assume($condition, true, $branch);
                }
            }
            $taint = $this->evaluate($arm->body, $branch);
            if (!$branch->dead) {
                $result = $result->union($taint);
            }
            $end->join($branch);
        }
        $this->replace($state, $end);

        return $result;
    }

    /**
     * @param Expr\Closure|Expr\ArrowFunction $node
     * @param array<int, Taint>               $arguments
     */
    private function closure(Expr $node, array $arguments, State $state): Taint
    {
        if (count($this->closureResults) >= self::MAX_CLOSURES) {
            return Taint::none();
        }

        $inner = new State();
        $inner->plain = $state->plain;
        if ($node instanceof Expr\ArrowFunction) {
            $inner->values = $state->values;
        } else {
            foreach ($node->uses as $use) {
                if (is_string($use->var->name)) {
                    $inner->values[$use->var->name] = $state->values[$use->var->name] ?? Taint::none();
                }
            }
        }
        foreach (array_values($node->params) as $position => $parameter) {
            if ($parameter->var instanceof Expr\Variable && is_string($parameter->var->name)) {
                $inner->values[$parameter->var->name] = $arguments[$position] ?? Taint::none();
            }
        }

        $loops = $this->loops;
        $this->loops = [];
        $this->closureResults[] = Taint::none();
        if ($node instanceof Expr\ArrowFunction) {
            $taint = $this->evaluate($node->expr, $inner);
        } else {
            $this->execute($node->stmts, $inner);
            $taint = Taint::none();
        }
        $taint = $taint->union(array_pop($this->closureResults) ?? Taint::none());
        $this->loops = $loops;

        if ($node instanceof Expr\Closure) {
            foreach ($node->uses as $use) {
                if ($use->byRef && is_string($use->var->name) && isset($inner->values[$use->var->name])) {
                    $state->values[$use->var->name] = ($state->values[$use->var->name] ?? Taint::none())->union($inner->values[$use->var->name]);
                }
            }
        }

        return $taint;
    }

    /**
     * @param Taint|null $piped the value that a pipe passes to a call that is not complete, as in "$value |> f(?)"
     */
    private function call(Expr\CallLike $node, State $state, ?Taint $piped = null): Taint
    {
        $object = Taint::none();
        if ($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall) {
            $object = $this->evaluate($node->var, $state);
            if ($node->name instanceof Expr) {
                $this->sink($node->name, 'a dynamic method call', Kind::CALLABLE, $this->evaluate($node->name, $state));
            }
        } elseif ($node instanceof Expr\FuncCall && $node->name instanceof Expr) {
            $name = $this->evaluate($node->name, $state);
            $this->sink($node->name, 'a dynamic function call', Kind::CALLABLE, $name);
        }
        if ($node->isFirstClassCallable() && null === $piped) {
            return Taint::none();
        }

        $fact = $this->facts->call($node);
        $arguments = Arguments::all($node);
        $isCall = null !== $piped || !in_array(null, $arguments, true);
        $values = [];
        foreach ($arguments as $position => $argument) {
            if (null === $argument) {
                $values[$position] = $piped ?? Taint::none();
                continue;
            }
            $values[$position] = $this->evaluate($argument->value, $state);
        }

        if ($node instanceof Expr\FuncCall && $node->name instanceof Expr) {
            $closure = $node->name instanceof Expr\Variable && is_string($node->name->name) ? $this->closures[$node->name->name] ?? null : $node->name;

            return $isCall && ($closure instanceof Expr\Closure || $closure instanceof Expr\ArrowFunction) ? $this->closure($closure, $values, $state) : Taint::none();
        }
        $route = $this->facts->route($node);
        if (null !== $route) {
            $this->route($node, $route, $state);
        }
        if (null === $fact) {
            return Taint::none();
        }

        // By the position of the parameter
        $taints = [];
        $nodes = [];
        foreach ($values as $position => $value) {
            $parameter = $fact->positions[$position] ?? $position;
            $argument = $arguments[$position];
            if (null !== $argument && $argument->unpack) {
                $value = $value->flat();
                foreach ([$parameter, $parameter + 1, $parameter + 2] as $target) {
                    $taints[$target] = isset($taints[$target]) ? $taints[$target]->union($value) : $value;
                }
                continue;
            }
            $taints[$parameter] = $value;
            if (null !== $argument) {
                $nodes[$parameter] = $argument->value;
            }
        }

        if (null !== $fact->specification) {
            $result = $this->knownCall($node, $fact, $fact->specification, $taints, $nodes, $object, $state);
        } else {
            $result = $this->analysedCall($node, $fact, $taints, $nodes, $state);
        }

        if (0 !== $fact->source) {
            $result = $result->union($this->source($fact->label, $fact->source, $node));
        }
        if (($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall || $node instanceof Expr\StaticCall) && $node->name instanceof Node\Identifier && isset($nodes[0]) && 1 === preg_match('/^(?:set|with|change|update)[A-Z]/', $node->name->name)) {
            $this->unpredictable($nodes[0], $node->name->name, $fact->label, $taints[0]);
        }

        $result = $this->higherOrder($fact->label, $arguments, $taints, $result, $state);
        if (!$isCall) {
            return Taint::none();
        }
        if ($fact->never) {
            $state->dead = true;
        }
        if ($fact->hasLaravel && isset(self::GUARDS[$fact->label], $nodes[0])) {
            $this->assume($nodes[0], self::GUARDS[$fact->label], $state);
        }

        return $result;
    }

    /**
     * Runs the action of a route with the parts of the URL as arguments.
     */
    private function route(Expr\CallLike $node, RouteFact $route, State $state): void
    {
        foreach ($route->methods as $index => [$callee, $label, $parameters]) {
            $id = $node->getStartFilePos().'-'.$node->getEndFilePos().'-route'.$index;
            $this->summary->addCall($id, [$callee], $label, $node->getStartLine(), $this->routeInput($route, $parameters, $node));
        }
        if (null !== $route->closure) {
            $this->closure($route->closure, $this->routeInput($route, $route->parameters, $node), $state);
        }
    }

    /**
     * @param array<int, string> $parameters
     *
     * @return array<int, Taint>
     */
    private function routeInput(RouteFact $route, array $parameters, Expr $node): array
    {
        $taints = [];
        foreach ($parameters as $position => $name) {
            $taints[$position] = $this->source('route parameter "'.$name.'"', $route->kinds($name), $node);
        }

        return $taints;
    }

    /**
     * @param array<int, Taint> $taints
     * @param array<int, Expr>  $nodes
     */
    private function knownCall(Expr\CallLike $node, CallFact $fact, CallSpecification $specification, array $taints, array $nodes, Taint $object, State $state): Taint
    {
        $isReturned = ('print_r()' === $fact->label || 'var_export()' === $fact->label) && isset($nodes[1]);
        foreach ($specification->sinks as $position => $kinds) {
            if ($isReturned) {
                break;
            }
            foreach ('*' === $position ? array_keys($taints) : [$position] as $argument) {
                $taint = 'this' === $argument ? $object : $taints[$argument] ?? Taint::none();
                if ($taint->isEmpty() || ($specification->textOnly && isset($nodes[$argument]) && $this->facts->isArray($nodes[$argument]))) {
                    continue;
                }
                $allowed = $kinds;
                if (0 !== ($kinds & Kind::HTML) && ($state->plain || $this->hasSafeHeaders($nodes, $state))) {
                    $allowed &= ~Kind::HTML;
                }
                $this->sink($nodes[$argument] ?? $node, $fact->label, $allowed, $taint);
            }
        }

        if ('header()' === $fact->label && isset($nodes[0])) {
            $this->header($nodes[0], $taints[0] ?? Taint::none(), $state);
        }

        $result = Taint::none();
        if (0 !== $specification->source) {
            $result = $this->source($fact->label, $specification->source, $node);
        }
        foreach ([0, 1] as $position) {
            // $request->get('password'), getenv('API_KEY')
            $key = isset($nodes[$position]) ? $this->constant($nodes[$position]) : null;
            if (null !== $key && ($specification->names || 0 !== ($specification->source & Kind::INPUT)) && Names::isSecret($key)) {
                $result = $result->union($this->source($fact->label.' "'.$key.'"', Kind::SECRET, $node));
            }
        }
        if (false !== strpos($fact->label, 'ookie') && isset($nodes[0], $nodes[1])) {
            $this->unpredictable($nodes[1], $this->constant($nodes[0]), $fact->label, $taints[1] ?? Taint::none());
        }
        if ($specification->reads) {
            $key = isset($nodes[0]) ? $this->constant($nodes[0]) : null;
            $result = $result->union($object->read($key))->union($taints[1] ?? Taint::none());
        }
        if (null !== $specification->sanitizes) {
            $taints[0] ??= Taint::none();
        }
        $passes = null !== $specification->sanitizes && [] === $specification->passes ? [0] : $specification->passes;
        foreach ($this->passed($fact, $passes, $taints, $nodes) as $position) {
            $result = $result->union('this' === $position ? $object : $taints[$position] ?? Taint::none());
        }
        if ('sprintf()' === $fact->label || 'substr()' === $fact->label || 'mb_substr()' === $fact->label) {
            // sprintf('%06d', rand()), substr($letters, rand(0, 25), 1)
            foreach ($taints as $position => $taint) {
                $result = $result->union($taint->flat()->keep('sprintf()' === $fact->label ? Kind::NATURE : (0 === $position ? 0 : Kind::RANDOM)));
            }
        }
        if ('array_keys()' === $fact->label) {
            $result = $result->read(Origin::KEYS);
        }
        if (null !== $specification->sanitizes) {
            $result = $result->remove($specification->sanitizes);
        }
        if (!isset(self::KEEP_KEYS[$fact->label]) && !$specification->reads) {
            $result = $result->flat();
            if (0 === $specification->source) {
                $result = $result->changed();
            }
        }
        if ($specification->hashes) {
            $result = $result->map(static function (Origin $origin): Taint {
                return Taint::from(0 !== ($origin->kinds & Kind::TIME) ? $origin->withKinds(($origin->kinds & ~Kind::TIME) | Kind::WEAK_RANDOM) : $origin);
            });
        }
        $result = self::mixed($result);
        $filter = $this->filterPosition($fact->label, $specification);
        if (null !== $filter && isset($nodes[$filter])) {
            $result = $result->remove(self::FILTERS[$this->constant($nodes[$filter]) ?? ''] ?? 0);
        }
        if ('realpath()' === $fact->label) {
            $result = $result->asCanonical();
        } elseif ('sprintf()' === $fact->label && isset($nodes[0])) {
            $format = $this->constant($nodes[0]);
            if (null !== $format) {
                $result = $this->withPrefix($result, substr($format, 0, strcspn($format, '%')));
            }
        } elseif ('compact()' === $fact->label) {
            foreach ($nodes as $argument) {
                $name = $this->constant($argument);
                if (null !== $name) {
                    $result = $result->write($name, $state->values[$name] ?? Taint::none());
                }
            }
        }

        foreach ($specification->validates as $position => $kinds) {
            if (isset($nodes[$position])) {
                $this->clean($nodes[$position], $kinds, $state);
            }
        }

        foreach ($specification->writes as $target => $positions) {
            if (!isset($nodes[$target])) {
                continue;
            }
            $value = Taint::none();
            foreach ($positions as $position) {
                $value = $value->union('this' === $position ? $object : $taints[$position] ?? Taint::none());
            }
            $value = $value->flat();
            if ('preg_match()' === $fact->label && isset($nodes[0])) {
                $all = $value;
                foreach (Pattern::groups($this->constant($nodes[0]) ?? '') as $group => $kinds) {
                    $value = $value->write((string) $group, $all->changed()->remove(Kind::CONTENT & ~$kinds));
                }
            }
            $this->assign($nodes[$target], $value, $state);
        }

        return $result;
    }

    /**
     * Arguments that end in the result.
     *
     * @param list<array-key>   $positions
     * @param array<int, Taint> $taints
     * @param array<int, Expr>  $nodes
     *
     * @return list<array-key>
     */
    private function passed(CallFact $fact, array $positions, array $taints, array $nodes): array
    {
        if ('sprintf()' === $fact->label && isset($nodes[0])) {
            $format = $this->constant($nodes[0]);
            if (null !== $format && [] === array_filter($nodes, static fn(Expr $node): bool => $node instanceof Expr\Array_)) {
                return self::textArguments($format);
            }
        }

        return ['*'] === $positions ? array_keys($taints) : $positions;
    }

    /**
     * Arguments of sprintf() that are written as text. A %d cannot carry anything.
     *
     * @return list<int>
     */
    private static function textArguments(string $format): array
    {
        preg_match_all("/%(?:%|(?:(\\d+)\\$)?[-+0 ]*(?:'.)?[-+0 ]*\\d*(?:\\.\\d+)?([a-zA-Z]))/", $format, $matches, PREG_SET_ORDER);
        $positions = [];
        $next = 1;
        foreach ($matches as $match) {
            if (!isset($match[2])) {
                continue;
            }
            $position = '' !== ($match[1] ?? '') ? (int) $match[1] : $next++;
            if ('s' === $match[2]) {
                $positions[] = $position;
            }
        }

        return $positions;
    }

    /**
     * @param array<int, Taint> $taints
     * @param array<int, Expr>  $nodes
     */
    private function analysedCall(Expr\CallLike $node, CallFact $fact, array $taints, array $nodes, State $state): Taint
    {
        if ([] === $fact->callees) {
            return Taint::none();
        }

        if (null !== $fact->variadic) {
            $rest = Taint::none();
            foreach ($taints as $position => $taint) {
                if ($position >= $fact->variadic) {
                    $rest = $rest->write((string) ($position - $fact->variadic), $taint);
                    unset($taints[$position]);
                }
            }
            $taints[$fact->variadic] = $rest;
        }

        $id = $node->getStartFilePos().'-'.$node->getEndFilePos();
        $this->summary->addCall($id, $fact->callees, $fact->label, $node->getStartLine(), array_filter($taints, static fn(Taint $taint): bool => !$taint->isEmpty()));

        // The method may change the properties of the object
        if (($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall) && $node->var instanceof Expr\Variable && is_string($node->var->name)) {
            $state->forgetProperties($node->var->name);
        } elseif ($node instanceof Expr\StaticCall) {
            $state->forgetProperties('this');
        }

        foreach ($fact->references as $position => $unused) {
            if (isset($nodes[$position])) {
                $this->assign($nodes[$position], Taint::from(new Origin(Origin::CALL, $id.':'.$position, Kind::ANY)), $state);
            }
        }

        return $node instanceof Expr\New_ ? Taint::none() : Taint::from(new Origin(Origin::CALL, $id.':r', Kind::ANY));
    }

    /**
     * @param list<Node\Arg|null> $arguments
     * @param array<int, Taint> $taints
     */
    private function higherOrder(string $label, array $arguments, array $taints, Taint $result, State $state): Taint
    {
        $position = self::HIGHER_ORDER[$label] ?? null;
        if (null === $position || !isset($arguments[$position])) {
            return $result;
        }
        $closure = $arguments[$position]->value;
        if ($closure instanceof Expr\Variable && is_string($closure->name)) {
            $closure = $this->closures[$closure->name] ?? null;
        }
        if (!$closure instanceof Expr\Closure && !$closure instanceof Expr\ArrowFunction) {
            return $result;
        }

        unset($taints[$position]);
        $elements = [];
        foreach ($taints as $taint) {
            $elements[] = $taint->flat();
        }
        if ('array_reduce()' === $label || 'usort()' === $label || 'uasort()' === $label) {
            $elements = [$elements[0] ?? Taint::none(), $elements[0] ?? Taint::none()];
        } elseif ('preg_replace_callback()' === $label) {
            $elements = [$taints[2] ?? Taint::none()];
        }
        $value = $this->closure($closure, $elements, $state);

        if ('array_map()' === $label || 'call_user_func()' === $label || 'call_user_func_array()' === $label) {
            return $value->flat();
        }

        return 'array_reduce()' === $label || 'preg_replace_callback()' === $label ? $result->union($value->flat()) : $result;
    }

    private function assign(Expr $target, Taint $taint, State $state, bool $record = true): void
    {
        if ($target instanceof Expr\Variable) {
            if (is_string($target->name)) {
                $state->values[$target->name] = $taint;
                $state->forgetProperties($target->name);
            }
        } elseif ($target instanceof Expr\ArrayDimFetch) {
            $key = null;
            if (null !== $target->dim) {
                $name = $this->evaluate($target->dim, $state);
                $key = $this->constant($target->dim);
                $this->unpredictable($target, $key, 'the key "'.$key.'"', $taint);
                if (null === $key) {
                    $taint = $taint->flat()->union($name->flat());
                }
            }
            $this->assign($target->var, $this->current($target->var, $state)->write($key, $taint), $state, $record);
        } elseif ($target instanceof Expr\PropertyFetch || $target instanceof Expr\NullsafePropertyFetch || $target instanceof Expr\StaticPropertyFetch) {
            $name = self::propertyKey($target);
            if (null !== $name) {
                $state->values[$name] = $taint;
            }
            $property = $this->facts->property($target);
            if ($target->name instanceof Node\Identifier) {
                $name = $target->name->name;
                $this->unpredictable($target, $name, '$'.$name, $taint);
                if (Names::isUnpredictable($name)) {
                    // Already reported here, and not again where the property is read
                    $taint = $taint->remove(Kind::WEAK_RANDOM);
                }
            }
            if ($record && null !== $property) {
                $this->summary->addProperty($property, $taint);
            }
        } elseif ($target instanceof Expr\List_ || $target instanceof Expr\Array_) {
            $next = 0;
            foreach ($target->items as $item) {
                if (null === $item) {
                    ++$next;
                    continue;
                }
                $key = null !== $item->key ? $this->constant($item->key) : (string) $next++;
                $this->assign($item->value, $taint->read($key), $state, $record);
            }
        }
    }

    /**
     * Taint of a variable that is going to be written.
     */
    private function current(Expr $node, State $state): Taint
    {
        if ($node instanceof Expr\Variable && is_string($node->name)) {
            return $state->values[$node->name] ?? $this->superglobal($node->name, $node);
        }
        if ($node instanceof Expr\ArrayDimFetch) {
            return $this->current($node->var, $state)->read(null !== $node->dim ? $this->constant($node->dim) : null);
        }
        $name = self::propertyKey($node);

        return null !== $name ? $state->values[$name] ?? Taint::none() : Taint::none();
    }

    /**
     * Applies what a condition says about the variables, such as a check against a list.
     */
    private function assume(Expr $node, bool $truth, State $state): void
    {
        if ($node instanceof Expr\BooleanNot) {
            $this->assume($node->expr, !$truth, $state);
        } elseif ($node instanceof Expr\BinaryOp\BooleanAnd || $node instanceof Expr\BinaryOp\LogicalAnd) {
            if ($truth) {
                $this->assume($node->left, true, $state);
                $this->assume($node->right, true, $state);
            } else {
                $this->assumeAny($node->left, $node->right, false, $state);
            }
        } elseif ($node instanceof Expr\BinaryOp\BooleanOr || $node instanceof Expr\BinaryOp\LogicalOr) {
            if (!$truth) {
                $this->assume($node->left, false, $state);
                $this->assume($node->right, false, $state);
            } else {
                $this->assumeAny($node->left, $node->right, true, $state);
            }
        } elseif ($node instanceof Expr\BinaryOp\Identical || $node instanceof Expr\BinaryOp\Equal) {
            $this->assumeEqual($node, $truth, $state);
        } elseif ($node instanceof Expr\BinaryOp\NotIdentical || $node instanceof Expr\BinaryOp\NotEqual) {
            $this->assumeEqual($node, !$truth, $state);
        } elseif ($node instanceof Expr\Isset_) {
            if ($truth) {
                foreach ($node->vars as $variable) {
                    // isset($allowed[$name])
                    if ($variable instanceof Expr\ArrayDimFetch && null !== $variable->dim && self::isTrusted($this->quiet($variable->var, $state))) {
                        $this->clean($variable->dim, Kind::CONTENT, $state);
                    }
                }
            }
        } elseif ($node instanceof Expr\CallLike) {
            if ($truth) {
                $this->assumeCheck($node, $state);
            }
            if ($node instanceof Expr\FuncCall) {
                $this->assumeCall($node, $truth, $state);
            }
        }
    }

    /**
     * After a function that returned true, as the project declared.
     */
    private function assumeCheck(Expr\CallLike $node, State $state): void
    {
        $fact = $this->facts->call($node);
        if (null === $fact || null === $fact->specification || [] === $fact->specification->checks) {
            return;
        }
        foreach (Arguments::complete($node) ?? [] as $position => $argument) {
            $kinds = $fact->specification->checks[$fact->positions[$position] ?? $position] ?? 0;
            if (0 !== $kinds && !$argument->unpack) {
                $this->clean($argument->value, $kinds, $state);
            }
        }
    }

    /**
     * Only what both sides say is certain.
     */
    private function assumeAny(Expr $left, Expr $right, bool $truth, State $state): void
    {
        $other = clone $state;
        $this->assume($left, $truth, $state);
        $this->assume($left, !$truth, $other);
        $this->assume($right, $truth, $other);
        $state->join($other);
    }

    private function assumeEqual(Expr\BinaryOp $node, bool $truth, State $state): void
    {
        foreach ([[$node->left, $node->right], [$node->right, $node->left]] as [$value, $other]) {
            $constant = self::literal($other);
            if ($value instanceof Expr\FuncCall && null !== $constant) {
                if ('0' === $constant && self::isFunction($value, ['strpos', 'stripos'])) {
                    if ($truth) {
                        $this->assumePrefix($value, $state);
                    }
                } elseif ('true' === $constant || '1' === $constant) {
                    $this->assume($value, $truth, $state);
                } elseif ('false' === $constant || '0' === $constant) {
                    $this->assume($value, !$truth, $state);
                }

                return;
            }
            $text = $this->constant($other);
            $exact = $node instanceof Expr\BinaryOp\Identical || $node instanceof Expr\BinaryOp\NotIdentical || (null !== $text && !is_numeric($text));
            if ($truth && $exact) {
                $this->clean($value, Kind::CONTENT & ~$this->sharedKinds($value, $other, $state), $state);
            }
        }
    }

    private function assumeCall(Expr\FuncCall $node, bool $truth, State $state): void
    {
        $arguments = Arguments::complete($node);
        if (null === $arguments || [] === $arguments) {
            return;
        }

        if ($truth) {
            if (self::isFunction($node, ['ctype_alnum', 'ctype_alpha', 'ctype_digit', 'ctype_xdigit', 'is_numeric', 'is_int'])) {
                $this->clean($arguments[0]->value, Kind::CONTENT, $state);
            } elseif (isset($arguments[1]) && self::isFunction($node, ['in_array', 'array_key_exists', 'key_exists'])) {
                if (self::isTrusted($this->quiet($arguments[1]->value, $state))) {
                    $this->clean($arguments[0]->value, Kind::CONTENT, $state);
                }
            } elseif (isset($arguments[1]) && self::isFunction($node, ['preg_match'])) {
                $pattern = $this->constant($arguments[0]->value);
                if (null !== $pattern && self::isStrictPattern($pattern)) {
                    $this->clean($arguments[1]->value, Kind::CONTENT, $state);
                }
            } elseif (self::isFunction($node, ['str_starts_with'])) {
                $this->assumePrefix($node, $state);
            }
        } elseif (isset($arguments[1]) && self::isFunction($node, ['str_contains', 'strpos', 'strstr']) && '..' === $this->constant($arguments[1]->value)) {
            $this->clean($arguments[0]->value, self::FILES, $state);
        }
    }

    /**
     * A path from realpath() that starts with a known directory is inside of it.
     */
    private function assumePrefix(Expr\FuncCall $node, State $state): void
    {
        $arguments = Arguments::complete($node);
        if (!isset($arguments[1])) {
            return;
        }
        $value = $this->quiet($arguments[0]->value, $state);
        if ($value->isCanonical() && self::isTrusted($this->quiet($arguments[1]->value, $state))) {
            $this->clean($arguments[0]->value, self::FILES, $state);
        }
    }

    /**
     * Whether a pattern checks the whole text and only accepts characters that it names.
     */
    private static function isStrictPattern(string $pattern): bool
    {
        if (1 !== preg_match('/^\s*([^\sa-zA-Z0-9\\\\])(.*)([^\sa-zA-Z0-9\\\\])([a-zA-Z]*)$/s', $pattern, $parts) || false !== strpos($parts[4], 'm')) {
            return false;
        }
        if (1 !== preg_match('/^(?:\^|\\\\A)(.*)(?:\$|\\\\z|\\\\Z)$/s', $parts[2], $body)) {
            return false;
        }
        // Without what is escaped, and without the contents of the classes
        $rest = (string) preg_replace('/\\\\[^SDWNXHVCPp]/', '', $body[1]);
        if (1 === preg_match('/\\\\(?:[SDWNXHVCP]|p(?:[PSC]|\{(?:\^|[PSC][a-z]?\}|(?i:Any|Common)\})))|\[\^/', $rest)) {
            return false;
        }
        // "[:alnum:]" names what it accepts, but "[:print:]" or "[:^digit:]" do not
        $rest = (string) preg_replace('/\[:(?:alnum|alpha|digit|lower|upper|xdigit|word|space|blank):\]/', '', $rest);
        if (false !== strpos($rest, '[:')) {
            return false;
        }
        $rest = (string) preg_replace('/\[[^\]]*\]/', '', $rest);
        if (false !== strpos($rest, '.')) {
            return false;
        }

        do {
            $rest = (string) preg_replace('/\([^()]*\)/', '', $rest, -1, $count);
        } while ($count > 0);

        return false === strpos($rest, '|');
    }

    /**
     * Whether a value does not come from the user, as far as this function knows.
     */
    private static function isTrusted(Taint $taint): bool
    {
        foreach ($taint->origins() as $origin) {
            if (Origin::SOURCE === $origin->type && 0 !== ($origin->kinds & Kind::CONTENT)) {
                return false;
            }
        }

        return true;
    }

    /**
     * What a value may still carry if it is equal to another. In "$name === basename($name)", all but paths.
     */
    private function sharedKinds(Expr $value, Expr $other, State $state): int
    {
        $origins = $this->quiet($value, $state)->origins();
        $kinds = 0;
        foreach ($this->quiet($other, $state)->origins() as $key => $origin) {
            if (Origin::SOURCE === $origin->type || isset($origins[$key])) {
                $kinds |= $origin->kinds;
            }
        }

        return $kinds;
    }

    private function clean(Expr $node, int $kinds, State $state): void
    {
        if ($node instanceof Expr\Assign) {
            $node = $node->var;
        }
        // in_array(strtolower($name), [...]) also checks $name
        while ($node instanceof Expr\FuncCall && self::isFunction($node, ['strtolower', 'strtoupper', 'mb_strtolower', 'mb_strtoupper'])) {
            $arguments = Arguments::complete($node);
            if (!isset($arguments[0])) {
                break;
            }
            $node = $arguments[0]->value;
        }
        if ($node instanceof Expr\Variable || $node instanceof Expr\ArrayDimFetch || $node instanceof Expr\PropertyFetch || $node instanceof Expr\StaticPropertyFetch) {
            $taint = $this->quiet($node, $state);
            if (0 === $kinds || $taint->isEmpty()) {
                return;
            }
            $this->assign($node, $taint->remove($kinds), $state, false);

            // What was made with the value before the check is also safe
            if ($taint->isWhole()) {
                $origins = $taint->origins();
                foreach ($state->values as $name => $value) {
                    $state->values[$name] = $value->map(static fn(Origin $origin): Taint => Taint::from(isset($origins[$origin->key()]) ? $origin->withKinds($origin->kinds & ~$kinds) : $origin));
                }
            }
        }
    }

    /**
     * Evaluates an expression again, without its effects.
     */
    private function quiet(Expr $node, State $state): Taint
    {
        $summary = $this->summary;
        $this->summary = new Summary('', $this->file);
        $taint = $this->evaluate($node, clone $state);
        $this->summary = $summary;

        return $taint;
    }

    private function output(Expr $node, Taint $taint, string $label, State $state): void
    {
        if (!$state->plain) {
            $this->sink($node, $label, Kind::HTML, $taint);
        }
    }

    private function sink(Expr $node, string $label, int $kinds, Taint $taint): void
    {
        if (0 !== $kinds) {
            $this->summary->addSink($node->getStartFilePos().$label, $label, $node->getStartLine(), $kinds, $taint);
        }
    }

    /**
     * Where a value has a name that says that nobody should guess it.
     */
    private function unpredictable(Expr $node, ?string $name, string $label, Taint $taint): void
    {
        if (null !== $name && Names::isUnpredictable($name)) {
            $this->sink($node, $label, Kind::WEAK_RANDOM, $taint);
        }
    }

    private function header(Expr $node, Taint $taint, State $state): void
    {
        $text = $this->prefix($node);
        if (1 === preg_match('~^\s*content-type\s*:~i', $text)) {
            // The user must not choose the type, such as with "image/" followed by "svg+xml"
            $state->plain = self::isTrusted($taint) && 0 === preg_match('~html|svg|xml~i', $text);
        } elseif (1 === preg_match('~^\s*location\s*:\s*(.*)$~is', $text, $match)) {
            $this->sink($node, 'header()', Kind::REDIRECT, $this->withPrefix($taint, $match[1]));
        }
    }

    /**
     * Whether an array of headers says that the response is not HTML, or that it cannot run scripts.
     *
     * @param array<int, Expr> $nodes
     */
    private function hasSafeHeaders(array $nodes, State $state): bool
    {
        foreach ($nodes as $node) {
            if (!$node instanceof Expr\Array_) {
                continue;
            }
            foreach ($node->items as $item) {
                $name = null !== $item->key ? strtolower((string) $this->constant($item->key)) : '';
                $value = $this->prefix($item->value);
                if ('content-type' === $name && '' !== $value && 0 === preg_match('~html|svg|xml~i', $value) && self::isTrusted($this->quiet($item->value, $state))) {
                    return true;
                }
                if ('content-security-policy' === $name && 1 === preg_match('~(?:^|;)\s*sandbox\s*(?:;|$)~i', $value)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * A fixed start of an address decides the host, and so what follows cannot change it.
     */
    private function withPrefix(Taint $taint, string $prefix): Taint
    {
        if ('' === $prefix || $taint->isEmpty()) {
            return $taint;
        }
        if (1 === preg_match('~^https?://[^/?#\\\\@\s]+[/?#]~i', $prefix)) {
            return $taint->remove(Kind::URL | Kind::REDIRECT | Kind::PATH);
        }
        if (1 === preg_match('~^(?:/[^/\\\\]|[a-z0-9_.-]*[?#]|[a-z0-9_.-]+/)~i', $prefix)) {
            return $taint->remove(Kind::REDIRECT);
        }

        return $taint;
    }

    /**
     * Escaped values are safe if there is an open quote before them.
     */
    private function afterText(Taint $taint, string $text): Taint
    {
        // Escaped quotes do not open or close a text, but in "ESCAPE '\'" it is the backslash that is between quotes
        $text = (string) preg_replace(['/\\bESCAPE\s+\'\\\\\'(?!\')/i', '/\\\\./s'], '', $text);

        return 1 === substr_count($text, "'") % 2 || 1 === substr_count($text, '"') % 2 ? $taint->remove(Kind::UNQUOTED_SQL) : $taint;
    }

    /**
     * The known text of an expression, without its variables.
     */
    private function text(Expr $node): string
    {
        if ($node instanceof Expr\BinaryOp\Concat) {
            return $this->text($node->left).$this->text($node->right);
        }
        if ($node instanceof Scalar\InterpolatedString) {
            $text = '';
            foreach ($node->parts as $part) {
                $text .= $part instanceof Node\InterpolatedStringPart ? $part->value : '';
            }

            return $text;
        }

        return $this->constant($node) ?? '';
    }

    /**
     * The text that an expression always starts with.
     */
    private function prefix(Expr $node): string
    {
        if ($node instanceof Expr\BinaryOp\Concat) {
            $left = $this->constant($node->left);

            return null !== $left ? $left.$this->prefix($node->right) : $this->prefix($node->left);
        }
        if ($node instanceof Scalar\InterpolatedString) {
            $first = $node->parts[0] ?? null;

            return $first instanceof Node\InterpolatedStringPart ? $first->value : '';
        }

        return $this->constant($node) ?? '';
    }

    private function filterPosition(string $label, CallSpecification $specification): ?int
    {
        if ('filter_var()' === $label) {
            return 1;
        }

        return 'filter_input()' === $label || ($specification->reads && '::filter()' === substr($label, -10)) ? 2 : null;
    }

    private function constant(Expr $node): ?string
    {
        if ($node instanceof Scalar\String_) {
            return $node->value;
        }
        if ($node instanceof Scalar\Int_) {
            return (string) $node->value;
        }
        if ($node instanceof Expr\BinaryOp\Concat) {
            $left = $this->constant($node->left);
            $right = $this->constant($node->right);

            return null !== $left && null !== $right ? $left.$right : null;
        }

        return $this->facts->constant($node);
    }

    private static function literal(Expr $node): ?string
    {
        if ($node instanceof Scalar\Int_) {
            return (string) $node->value;
        }
        if ($node instanceof Expr\ConstFetch) {
            $name = $node->name->toLowerString();

            return in_array($name, ['true', 'false', 'null'], true) ? $name : null;
        }

        return null;
    }

    private static function isTrue(Expr $node): bool
    {
        return 'true' === self::literal($node) || '1' === self::literal($node);
    }

    /**
     * @param list<string> $names
     */
    private static function isFunction(Expr\FuncCall $node, array $names): bool
    {
        return $node->name instanceof Node\Name && in_array(strtolower($node->name->getLast()), $names, true);
    }

    /**
     * Name of a property in the state, if it belongs to a variable or a class.
     */
    private static function propertyKey(Expr $node): ?string
    {
        if ($node instanceof Expr\StaticPropertyFetch) {
            return $node->class instanceof Node\Name && $node->name instanceof Node\VarLikeIdentifier ? $node->class->toLowerString().'::'.$node->name->name : null;
        }
        if (($node instanceof Expr\PropertyFetch || $node instanceof Expr\NullsafePropertyFetch) && $node->var instanceof Expr\Variable && is_string($node->var->name) && $node->name instanceof Node\Identifier) {
            return $node->var->name.'->'.$node->name->name;
        }

        return null;
    }

    private function replace(State $state, State $new): void
    {
        $state->values = $new->values;
        $state->dead = $new->dead;
        $state->plain = $new->plain;
    }
}
