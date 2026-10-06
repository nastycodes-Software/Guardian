<?php

/*
 * A tiny "existing application" used by the integration tests. It knows nothing about
 * Guardian except for two optional API calls (failed login / suspicious event reporting).
 */

declare(strict_types=1);

header('X-Powered-By: PHP/legacy-app');

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);

switch ($path) {
    case '/':
        echo 'Welcome to the shop. q=' . htmlspecialchars((string) ($_GET['q'] ?? ''));
        break;

    case '/comment':
        echo 'Thanks for your comment: ' . htmlspecialchars((string) ($_POST['text'] ?? ''));
        break;

    case '/api/echo':
        header('Content-Type: application/json');
        echo json_encode(['received' => json_decode((string) file_get_contents('php://input'), true)]);
        break;

    case '/login':
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['password'] ?? '') !== 'correct') {
            if (class_exists(\Guardian\Guardian::class, false)) {
                \Guardian\Guardian::reportFailedLogin();
            }
            http_response_code(401);
            echo 'Invalid credentials';
            break;
        }
        echo 'Logged in';
        break;

    case '/honeypot':
        if (class_exists(\Guardian\Guardian::class, false)) {
            \Guardian\Guardian::reportSuspicious('Honeypot form field filled', 70);
        }
        echo 'ok';
        break;

    case '/decision':
        $d = class_exists(\Guardian\Guardian::class, false) ? \Guardian\Guardian::currentDecision() : null;
        echo $d === null ? 'none' : $d->action->value;
        break;

    default:
        http_response_code(404);
        echo 'Not found';
}
