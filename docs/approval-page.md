# The approval page

The approval page is where a person decides whether an assistant may use your app with their account; it uses your sign-in and you can restyle it.

## What it shows

The page names the app by evidence, never by the name the app gives itself:

| The app is | Because | The page says |
| --- | --- | --- |
| **Verified** | Its metadata document URL is a known client's, or the callback it uses is one of a known client's callbacks | "Connect Claude to Your App?", and where its details come from |
| **Unreviewed** | Nothing proves who it is | "Connect an app to Your App?", the name it calls itself, its host, and "only continue if you just added Your App to this app yourself" |
| **A look-alike** | It isn't verified, and its name imitates a known client or a protected name, also with look-alike letters from other alphabets | "This app isn't Claude" and tells the person to cancel |

When the callback goes to `127.0.0.1` or `localhost`, the page adds that this connects a program on this computer.

The service name comes from `APP_NAME`.

## Guests

A visitor who isn't signed in sees **Log in** and, if you set a register page, **Create an account**:

```rust
McpOAuthServiceProvider::<model::Users<User>>::new()
    .register_url("/register")
```

**Log in** goes through a route behind the framework's `Authenticate` middleware, which remembers the page and sends the guest to your login page. A login handler that ends with `Redirect::intended(..)` brings them back to the approval page.

## Who may approve

```rust
McpOAuthServiceProvider::<model::Users<User>>::new()
    .can_approve(|user: User| async move { Ok(user.email_verified_at.is_some()) })
```

A person who may not approve sees the page without the **Connect** button.

## Names and wording

```rust
use laravel_rust_mcp_oauth::UserDisplay;

McpOAuthServiceProvider::<model::Users<User>>::new()
    .user_display(|user: &User| UserDisplay { name: user.name.clone(), email: user.email.clone() })
    .scope_label("mcp", "Read your projects and tasks")
    .protect_name("Your Company")
```

- `user_display`: the framework's `Authenticatable` only has an ID, so the page needs you to say what to show. Without it the page says "Your account".
- `scope_label`: what each scope lets the app do, in your words.
- `protect_name`: more names an unreviewed app may not use. "Anthropic", "OpenAI" and the known clients' names are protected already.

## Your own design

The crate ships two MiniJinja views: `mcp-oauth::approve` and `mcp-oauth::problem`. Put your own in `resources/views/vendor/mcp-oauth/approve.html` and `problem.html`, in any engine your app registers with the framework's views.

`approve` gets:

| Field | What |
| --- | --- |
| `service_name` | Your `APP_NAME` |
| `app.name` | The verified name, or the host |
| `app.verdict` | `"Verified"`, `"Unreviewed"` or `"Lookalike"` |
| `app.host` | Where the app's details come from |
| `app.local` | Whether the callback is a program on this computer |
| `app.claimed_name` | The name the app gave itself, when it isn't verified |
| `app.imitates` | For a look-alike, the name it imitates |
| `user` | `name` and `email`, or nothing for a guest |
| `available` | Whether this person may approve |
| `scopes` | A list of `scope` and `label` |
| `sign_in_url`, `register_url` | The guest links |
| `decide_url`, `csrf_token` | The form: `POST` to `decide_url` with `_token` and `decision` set to `approve`, `deny` or `switch` |

`problem` gets `error_description`. It shows when the request can't be trusted enough to send the person back to the app, such as an unknown client or a callback the client never registered.

The page is sent with `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Cache-Control: private, no-store` and `Referrer-Policy: same-origin`, so it can't be framed or cached. Keep the form's `_token` field: the framework's CSRF check protects it.

## The decision

- **Connect** creates the grant (or reuses the one this person already has with this app) and sends the browser back to the app with a one-time code.
- **Cancel** sends it back with `error=access_denied`.
- **Use another account** signs the person out and returns to the page.

At most `MCP_OAUTH_APPROVALS_PER_HOUR` approvals per account (10 by default).
