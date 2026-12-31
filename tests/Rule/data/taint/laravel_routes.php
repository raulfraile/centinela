<?php

namespace Centinela\Examples\LaravelRoutes;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Route;

final class User extends Model
{
    public static function named(string $name): self
    {
        return new self();
    }
}

final class UserController
{
    public function show(Request $request, string $id): void
    {
        DB::select('SELECT * FROM users WHERE id = '.$id); // error: sql
        DB::select('SELECT * FROM users WHERE id = ?', [$id]);
        File::get('/data/'.$id);
    }

    public function number(string $id, int $page): void
    {
        DB::select('SELECT * FROM users WHERE id = '.$id.' LIMIT '.$page);
    }

    public function file($path): void
    {
        File::get('/data/'.$path); // error: path
    }

    public function model(User $user, ?string $order = null): void
    {
        DB::select('SELECT * FROM users ORDER BY '.$order); // error: sql
    }

    public function notARoute(string $id): void
    {
        DB::select('SELECT * FROM users WHERE id = '.$id);
    }
}

final class PhotoController
{
    public function destroy(string $photo): void
    {
        DB::select('DELETE FROM photos WHERE id = '.$photo); // error: sql
    }

    public function other(string $photo): void
    {
        DB::select('DELETE FROM photos WHERE id = '.$photo);
    }
}

final class InvokableController
{
    public function __invoke(string $id): void
    {
        DB::select('SELECT * FROM users WHERE id = '.$id); // error: sql
    }
}

final class GroupedController
{
    public function show(string $id): void
    {
        DB::select('SELECT * FROM users WHERE id = '.$id); // error: sql
    }
}

function routes(): void
{
    Route::controller(GroupedController::class)->group(static function (): void {
        Route::get('/grouped/{id}', 'show');
    });
    Route::get('/users/{id}', [UserController::class, 'show'])->name('user');
    Route::get('/users/{id}/{page}', [UserController::class, 'number'])->name('page')->whereNumber('id');
    Route::get('/files/{path}', [UserController::class, 'file'])->where('path', '.*');
    Route::get('/users/{user}/{order?}', 'Centinela\Examples\LaravelRoutes\UserController@model');
    Route::resource('photos', PhotoController::class);
    Route::middleware('web')->group(static function (): void {
        Route::match(['get', 'post'], '/invoke/{id}', InvokableController::class);
    });

    Route::get('/a/{name}', static function (Request $request, string $name): void {
        DB::select("SELECT * FROM users WHERE name = '$name'"); // error: sql
    });
    Route::get('/b/{name}', static fn(string $name) => DB::select("SELECT * FROM users WHERE name = '$name'")); // error: sql
    Route::middleware('web')->get('/c/{name}', static function ($name): void {
        DB::select("SELECT * FROM users WHERE name = '$name'"); // error: sql
    });
    Route::get('/d/{name}', static function (string $name): void {
        DB::select("SELECT * FROM users WHERE name = '$name'");
    })->where(['name' => '[a-z]+']);
    Route::get('/e/{name}', static function (int $name): void {
        DB::select("SELECT * FROM users WHERE id = $name");
    });
    Route::get('/f', static function (Request $request): void {
        DB::select($request->input('sort')); // error: sql
    });
}

function queries(Request $request, User $user): void
{
    $order = $request->input('order');
    User::where('active', 1)->whereRaw("name = '$order'"); // error: sql
    User::where('active', 1)->latest()->orderByRaw($order); // error: sql
    User::where('active', 1)->whereRaw('name = ?', [$order]);
    $user->where('active', 1)->orderByRaw($order); // error: sql
    User::named('a')->where('active', 1)->orderByRaw($order); // error: sql
    User::named('a')->unknown($order);
}
