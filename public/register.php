<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

function e(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
}

function post_string(string $key): string
{
    $value = $_POST[$key] ?? '';
    return is_string($value) ? $value : '';
}

$error = '';
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim(post_string('username'));
    $password = post_string('password');

    if (!csrf_validate(post_string('csrf_token'))) {
        http_response_code(403);
        $error = 'Invalid request token.';
    } elseif ($username === '' || mb_strlen($username) > 50 || $password === '') {
        http_response_code(422);
        $error = 'Username (max 50 characters) and password are required.';
    } elseif (!user_create($username, $password)) {
        http_response_code(409);
        $error = 'This username is already taken.';
    } else {
        header('Location: login.php', true, 302);
        exit;
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <?php if ($error !== '') { ?>
    <p style="color:red"><?php echo e($error); ?></p>
  <?php } ?>
  <form method="post" action="register.php">
    <input type="hidden" name="csrf_token" value="<?php echo e(csrf_token()); ?>">
    <label>Username <input name="username" value="<?php echo e($username); ?>" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
  <p><a href="login.php">Login</a></p>
</body></html>