<?php

namespace Tests\Feature\Http;

use App\Http\Request;
use Illuminate\Testing\TestResponse;
use Symfony\Component\HttpFoundation\Request as SymfonyRequest;
use Symfony\Component\HttpFoundation\Response;
use Tests\TestCase;

/**
 * Requests as public/index.php captures them (App\Http\Request), with the server variables a web
 * server sets when it serves the installation folder and the .htaccess there sends requests on to
 * public/: the routes answer at their own paths only, not below the folder of the script.
 */
class RequestPathTest extends TestCase
{
    private const string TOKEN = 'request-path-admin-token';

    protected function vaultwardenEnvironment(): array
    {
        return ['ADMIN_TOKEN' => self::TOKEN];
    }

    public function test_routes_do_not_answer_below_the_folder_of_the_script(): void
    {
        $this->served('/admin', '/public')->assertStatus(200)->assertSee('Authentication key needed to continue');
        $this->served('/api/alive', '/public')->assertStatus(200);
        $this->served('/alive', '/public')->assertStatus(200);

        foreach (['/public/admin', '/%70ublic/admin', '/publi%63/admin', '/public/admin/users'] as $path) {
            $this->served($path, '/public')->assertStatus(404);
        }
        // A file system that ignores case finds public/ for these too, and the script name follows the request.
        foreach (['/Public', '/PUBLIC', '/pUbLiC'] as $folder) {
            $this->served("{$folder}/admin", $folder)->assertStatus(404);
        }
        // Not below /api either: the 404 page of the web vault.
        $this->served('/public/api/alive', '/public')->assertStatus(404)->assertHeader('Content-Type', 'text/html; charset=utf-8');
        $this->served('/public/alive', '/public')->assertStatus(404);
    }

    public function test_the_admin_login_does_not_answer_below_the_folder_of_the_script(): void
    {
        $this->served('/public/admin', '/public', 'POST', 'token='.self::TOKEN)->assertStatus(404)->assertCookieMissing('VW_ADMIN');
        $this->served('/admin', '/public', 'POST', 'token='.self::TOKEN)->assertStatus(200)->assertCookie('VW_ADMIN');
    }

    public function test_the_documented_document_root_is_unchanged(): void
    {
        $this->served('/admin', '')->assertStatus(200)->assertSee('Authentication key needed to continue');
        $this->served('/api/alive', '')->assertStatus(200);
        $this->served('/public/admin', '')->assertStatus(404);
        $this->served('/index.php/admin', '')->assertStatus(404);
    }

    /**
     * A request that the web server hands to <folder>/index.php.
     *
     * @return TestResponse<Response>
     */
    private function served(string $path, string $folder, string $method = 'GET', string $form = ''): TestResponse
    {
        $server = [
            'SCRIPT_NAME' => "{$folder}/index.php",
            'SCRIPT_FILENAME' => base_path('public/index.php'),
            'PHP_SELF' => "{$folder}/index.php",
        ];
        if ($form !== '') {
            $server['CONTENT_TYPE'] = 'application/x-www-form-urlencoded';
            parse_str($form, $parameters);
        }

        return $this->call($method, $path, $parameters ?? [], server: $server, content: $form === '' ? null : $form);
    }

    /**
     * @param  SymfonyRequest  $symfonyRequest
     */
    protected function createTestRequest($symfonyRequest): Request
    {
        return Request::createFromBase($symfonyRequest);
    }
}
