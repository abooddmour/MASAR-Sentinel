# Live HTTP walkthrough: hardened edition

Served with `flask serve` on 127.0.0.1:8807. Synthetic data only. Recorded 22/12/2026 08:24 UTC.

## Sign in as demo-analyst

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=demo-analyst&password=%3Csynthetic+password%3E
```

```http
HTTP/1.1 303
Location: /
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
Set-Cookie: masar_hardened=.eJwNzLk…; HttpOnly; Path=/; SameSite=Strict
X-Request-ID: 9afbf864a966462ebd10645157755294

<!doctype html> <html lang=en> <title>Redirecting...</title> <h1>Redirecting...</h1> <p>You should be redirected automatically to the target URL: <a href="/">/</a>. If not, click the link. 
```

## V-01 SQL injection probe

```http
GET /records?q=zz%27%29%29+OR+1%3D1+-- HTTP/1.1
```

```http
HTTP/1.1 200
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Request-ID: 6029e55e6bcf4f8d81e7af69127590c0

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Records · MASAR Sentinel</title> <link…
```

## Sign in as demo-analyst

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=demo-analyst&password=%3Csynthetic+password%3E
```

```http
HTTP/1.1 303
Location: /
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
Set-Cookie: masar_hardened=.eJwNzLE…; HttpOnly; Path=/; SameSite=Strict
X-Request-ID: 2abd7e182dd54fd8b98d916bcd321240

<!doctype html> <html lang=en> <title>Redirecting...</title> <h1>Redirecting...</h1> <p>You should be redirected automatically to the target URL: <a href="/">/</a>. If not, click the link. 
```

## V-02 object reference 3

```http
GET /records/3 HTTP/1.1
```

```http
HTTP/1.1 403
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Request-ID: 0a1b7e0d87cf40edad1c5e30c7ed3632

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Forbidden · MASAR Sentinel</title> <li…
```

## V-02 object reference 4

```http
GET /records/4 HTTP/1.1
```

```http
HTTP/1.1 403
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Request-ID: 97b9ec44b8184903be71c4f766193622

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Forbidden · MASAR Sentinel</title> <li…
```

## V-02 object reference 5

```http
GET /records/5 HTTP/1.1
```

```http
HTTP/1.1 403
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Request-ID: f38bbbd25e804f24aea74ad2fe002fda

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Forbidden · MASAR Sentinel</title> <li…
```

## Sign in as demo-analyst

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=demo-analyst&password=%3Csynthetic+password%3E
```

```http
HTTP/1.1 303
Location: /
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
Set-Cookie: masar_hardened=.eJwNzLk…; HttpOnly; Path=/; SameSite=Strict
X-Request-ID: d9adbf0b86be4a2eb1d570bbb8ac1c64

<!doctype html> <html lang=en> <title>Redirecting...</title> <h1>Redirecting...</h1> <p>You should be redirected automatically to the target URL: <a href="/">/</a>. If not, click the link. 
```

## V-03 store a script

```http
POST /records/new HTTP/1.1
_csrf=%3Ctoken%3E&title=Shift+notes&summary=%3Cscript%3Edocument.title%3Ddocument.cookie%3C%2Fscript%3E&state=Open
```

```http
HTTP/1.1 303
Location: /records/7
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
Set-Cookie: masar_hardened=.eJwNzEs…; HttpOnly; Path=/; SameSite=Strict
X-Request-ID: 4526e71582af4bd3865cdab2a690eb37

<!doctype html> <html lang=en> <title>Redirecting...</title> <h1>Redirecting...</h1> <p>You should be redirected automatically to the target URL: <a href="/records/7">/records/7</a>. If not, click the link. 
```

## V-03 open the record

```http
GET /records/7 HTTP/1.1
```

```http
HTTP/1.1 200
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
Set-Cookie: masar_hardened=.eJwNzLk…; HttpOnly; Path=/; SameSite=Strict
X-Request-ID: bdce7d16fe35436399055a051162964c

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Shift notes · MASAR Sentinel</title> <…
```

## Sign in as demo-analyst

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=demo-analyst&password=%3Csynthetic+password%3E
```

```http
HTTP/1.1 303
Location: /
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
Set-Cookie: masar_hardened=.eJwNzLk…; HttpOnly; Path=/; SameSite=Strict
X-Request-ID: c0fa8508510b493fb37f0098cb5a7400

<!doctype html> <html lang=en> <title>Redirecting...</title> <h1>Redirecting...</h1> <p>You should be redirected automatically to the target URL: <a href="/">/</a>. If not, click the link. 
```

## V-04 state change without the anti-forgery token

```http
POST /account HTTP/1.1
display_name=changed-by-forged-request
```

```http
HTTP/1.1 403
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Request-ID: 58fc261d7f4a4349bd3aa8949dc6b306

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Forbidden · MASAR Sentinel</title> <li…
```

## V-05 guess 1

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=intern&password=spring2026
```

```http
HTTP/1.1 401
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Request-ID: fed190cf8ef846ea94286bc9deb78b60

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Sign in · MASAR Sentinel</title> <link…
```

## V-05 guess 30

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=intern&password=hello123
```

```http
HTTP/1.1 429
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Request-ID: c6ef618b2c6b4646b3ef75d27d25c337

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Sign in · MASAR Sentinel</title> <link…
```

## V-06 demo-admin

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=demo-admin&password=not+the+password+at+all
```

```http
HTTP/1.1 401
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Request-ID: 77dba81fb2244c9099622d9844802bf7

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Sign in · MASAR Sentinel</title> <link…
```

## V-06 no-such-user

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=no-such-user&password=not+the+password+at+all
```

```http
HTTP/1.1 401
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Request-ID: 0ff098cc0531447bb4529d0aae1d0308

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Sign in · MASAR Sentinel</title> <link…
```

## V-06 demo-analyst

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=demo-analyst&password=not+the+password+at+all
```

```http
HTTP/1.1 401
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Request-ID: ab8ea4026f0844d69315953860da9186

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Sign in · MASAR Sentinel</title> <link…
```

## V-06 ghost-account

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=ghost-account&password=not+the+password+at+all
```

```http
HTTP/1.1 401
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Request-ID: 5c2d2bf9c6b5409d9f1167a9a1810633

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Sign in · MASAR Sentinel</title> <link…
```

## Sign in as demo-analyst with next=https://phish.invalid/welcome

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=demo-analyst&password=%3Csynthetic+password%3E&next=https%3A%2F%2Fphish.invalid%2Fwelcome
```

```http
HTTP/1.1 303
Location: /
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
Set-Cookie: masar_hardened=.eJwNzLs…; HttpOnly; Path=/; SameSite=Strict
X-Request-ID: e98362f65e744537967b1073c16b753a

<!doctype html> <html lang=en> <title>Redirecting...</title> <h1>Redirecting...</h1> <p>You should be redirected automatically to the target URL: <a href="/">/</a>. If not, click the link. 
```

## Sign in as demo-analyst

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=demo-analyst&password=%3Csynthetic+password%3E
```

```http
HTTP/1.1 303
Location: /
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
Set-Cookie: masar_hardened=.eJwNzLk…; HttpOnly; Path=/; SameSite=Strict
X-Request-ID: 48e94d2b6a3c44b58db16503d507f352

<!doctype html> <html lang=en> <title>Redirecting...</title> <h1>Redirecting...</h1> <p>You should be redirected automatically to the target URL: <a href="/">/</a>. If not, click the link. 
```

## V-08 path traversal

```http
GET /documents/open?name=..%2Frestricted%2Fescrow-keys.txt HTTP/1.1
```

```http
HTTP/1.1 404
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Request-ID: 294116005d684c839a1ed4cfdfbc16c8

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Not Found · MASAR Sentinel</title> <li…
```

## Sign in as demo-analyst

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=demo-analyst&password=%3Csynthetic+password%3E
```

```http
HTTP/1.1 303
Location: /
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
Set-Cookie: masar_hardened=.eJwNzLl…; HttpOnly; Path=/; SameSite=Strict
X-Request-ID: 7b70c6d423ed4554bbbb4a1b81b1ee85

<!doctype html> <html lang=en> <title>Redirecting...</title> <h1>Redirecting...</h1> <p>You should be redirected automatically to the target URL: <a href="/">/</a>. If not, click the link. 
```

## V-10 malformed sort key

```http
GET /records?sort=title%27 HTTP/1.1
```

```http
HTTP/1.1 200
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
X-Request-ID: 763e4f50219647aca3049d7e15f3b3e0

 <!doctype html> <html lang="en"> <head> <meta charset="utf-8"> <meta name="viewport" content="width=device-width, initial-scale=1"> <meta name="color-scheme" content="dark"> <title>Records · MASAR Sentinel</title> <link…
```

## Sign in as demo-analyst

```http
POST /login HTTP/1.1
_csrf=%3Ctoken%3E&username=demo-analyst&password=%3Csynthetic+password%3E
```

```http
HTTP/1.1 303
Location: /
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
Set-Cookie: masar_hardened=.eJwNzLs…; HttpOnly; Path=/; SameSite=Strict
X-Request-ID: eaaa32e3cdd64a3bbfd109bb6e50a29d

<!doctype html> <html lang=en> <title>Redirecting...</title> <h1>Redirecting...</h1> <p>You should be redirected automatically to the target URL: <a href="/">/</a>. If not, click the link. 
```

## V-09 mass assignment of role

```http
POST /account HTTP/1.1
_csrf=%3Ctoken%3E&display_name=Omar+%28synthetic%29&role=administrator
```

```http
HTTP/1.1 303
Location: /account
Content-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
Set-Cookie: masar_hardened=.eJwNjUF…; HttpOnly; Path=/; SameSite=Strict
X-Request-ID: 178543150e4c4c78bbd6688f9338eb5f

<!doctype html> <html lang=en> <title>Redirecting...</title> <h1>Redirecting...</h1> <p>You should be redirected automatically to the target URL: <a href="/account">/account</a>. If not, click the link. 
```

## Incidents opened by the walkthrough

| Rule | Severity | Hits |
|---|---|---|
| DET-01 | Medium | 3 |
| DET-02 | Medium | 1 |
| DET-03 | Medium | 25 |
| DET-04 | High | 5 |
| DET-05 | High | 3 |
| DET-06 | High | 4 |
| DET-08 | Critical | 1 |
| DET-11 | Low | 1 |
