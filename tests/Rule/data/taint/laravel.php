<?php

namespace Centinela\Examples\Laravel;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Facades\Request as RequestFacade;
use Illuminate\Support\Facades\Storage;

final class User extends Model {}

final class SearchRequest extends FormRequest
{
    public string $table = 'users';

    public function order(): string
    {
        return $this->input('order');
    }
}

final class UserController
{
    public function database(Request $request): void
    {
        $name = $request->input('name');
        DB::table('users')->where('name', $name);
        DB::table('users')->whereRaw("name = '$name'"); // error: sql
        DB::table('users')->whereRaw('name = ?', [$name]);
        DB::select('SELECT * FROM users WHERE name = '.$name); // error: sql
        DB::select('SELECT * FROM users WHERE name = ?', [$name]);
        DB::select('SELECT * FROM users WHERE name = '.DB::escape($name));
        DB::select('SELECT * FROM users WHERE id = '.$request->integer('id'));
        User::whereRaw("name = '$name'"); // error: sql
        DB::table('users')->where('active', 1)->orderByRaw($name); // error: sql
    }

    public function input(Request $request): void
    {
        DB::select($request->sort); // error: sql
        DB::select($request->content); // error: sql
        DB::select(request('sort')); // error: sql
        DB::select(request()->input('sort')); // error: sql
        DB::select(RequestFacade::input('sort')); // error: sql
        DB::select($request->string('sort')->trim()->toString()); // error: sql
        DB::select($request->validate(['sort' => 'required'])['sort']); // error: sql
        DB::select($request->ip());
    }

    public function form(SearchRequest $request): void
    {
        DB::select($request->validated('sort')); // error: sql
        DB::select($request->safe()->input('sort')); // error: sql
        DB::select($request->order()); // error: sql
        DB::select('SELECT * FROM '.$request->table);
    }

    public function output(Request $request): void
    {
        response($request->name); // error: html
        response(e($request->name));
        response($request->all());
        response(['name' => $request->name]);
        response()->make('<b>'.$request->name); // error: html
        response()->json(['name' => $request->name]);
        Blade::render($request->name); // error: template
        Blade::render('{{ $name }}', ['name' => $request->name]);
    }

    public function guards(Request $request): void
    {
        $order = $request->input('order');
        abort_unless($order, 404);
        DB::select('SELECT * FROM users ORDER BY '.$order); // error: sql
        abort_unless(in_array($order, ['name', 'id'], true), 404);
        DB::select('SELECT * FROM users ORDER BY '.$order);

        $table = $request->input('table');
        abort_if(!in_array($table, ['a', 'b'], true), 404);
        DB::select('SELECT * FROM '.$table);

        $column = $request->input('column');
        abort_if(in_array($column, ['a', 'b'], true), 404);
        DB::select('SELECT * FROM users ORDER BY '.$column); // error: sql
        throw_unless(1 === preg_match('/^[a-z]+$/D', $column), \RuntimeException::class);
        DB::select('SELECT * FROM users ORDER BY '.$column);
    }

    public function others(Request $request): void
    {
        redirect($request->next); // error: redirect
        redirect()->away($request->next); // error: redirect
        redirect('/users');
        Http::get($request->url_address); // error: url
        Http::get('https://example.com/', ['q' => $request->q]);
        Process::run('ls '.$request->path); // error: shell
        Process::run(['ls', $request->path]);
        File::get('/data/'.$request->file); // error: path
        Storage::get($request->file);
        response()->download('/data/'.$request->file); // error: path
    }
}
