# aurthor2 - Spring Boot Security Starter

**A plug-and-play Spring Boot Starter providing production-ready JWT authentication, refresh tokens, and RBAC out of the box.**

aurthor2 completely abstracts away Spring Security boilerplate. By simply adding this library as a dependency, your Spring application instantly gains a stateless authentication system, secure database models, and pre-built auth endpoints.

## Features
* **Zero-Code Configuration:** Hooks directly into Spring's AutoConfiguration. No `@EnableWebSecurity` or `SecurityFilterChain` required in your host app.
* **Dual-Token Architecture:** Short-lived JWT Access Tokens combined with stateful, database-backed Refresh Tokens.
* **Fail-Fast Validation:** Validates cryptographic keys and expiration limits before Tomcat starts, preventing silent runtime failures.
* **Host-DB Piggybacking:** Automatically generates `users`, `roles`, and `refresh_tokens` tables inside your host application's existing database.
* **Developer Experience (DX):** Custom meta-annotations (`@CurrentUser`, `@AurthorAdminOnly`) to secure endpoints with zero boilerplate.

---

## Quick Start

### 1. Prerequisites
Your host application **must** have Spring Data JPA and a configured database connection (PostgreSQL, MySQL, H2, etc.). aurthor2 requires an active `DataSource` to inject its security tables.

### 2. Installation (Local Installation)
Currently, the recommended way to use aurthor2 is to build it locally into your `.m2` repository.

1. Clone this repository:
   ```bash
   git clone https://github.com/darthchild/aurthor2.git
   ```
2. Build and install the starter locally:
   ```bash
   cd aurthor2
   mvn clean install
   ```
3. Add the dependency to your host project's `pom.xml`:
   ```xml
   <dependency>
       <groupId>com.darthchild</groupId>
       <artifactId>aurthor-spring-boot-starter</artifactId>
       <version>1.0.0</version>
   </dependency>
   ```

### 3. Configuration
Add the following properties to your host application's `application.yml`.

> ⚠️ **Fail-Fast Trigger:** The application will **abort startup** if the secret is less than 32 bytes (256-bit) or if the refresh token expiration is shorter than the access token.

```yaml
aurthor:
  security:
    jwt:
      enabled: true
      # Must be a valid Base64 string, minimum 32 bytes when decoded (for HS256)
      secret: "your-secure-base64-encoded-secret-key-goes-here=="
      access-token-expiration: PT15M  # 15 minutes
      refresh-token-expiration: PT7D  # 7 days
      frontend-url: "http://localhost:3000"
      init-demo-users: true # Injects 'user1' and 'admin' into DB on startup
      public-endpoints:
        - "/api/public/**"
        - "/h2-console/**"
```

---

## API Endpoints & Usage Examples

aurthor2 automatically exposes the following endpoints via `AuthController`. Below is the description and expected payload for each.

### 1. Register User 
Registers a new user in the database with BCrypt password hashing.

**Request:** `POST /auth/register`
```json
{
    "username": "user101",
    "password": "password123",
    "enabled" : true,
    "roles" : ["ROLE_USER"]
}
```
**Response (201 Created):**
```text
User created successfully!
```

### 2. Login & Authenticate
Authenticates credentials and returns an Access Token (JWT) along with a stateful Refresh Token.

**Request:** `POST /auth/login`
```json
{
    "username": "user101",
    "password": "lol123"
}
```
**Response (200 OK):**
```json
{
    "accessToken": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIi...",
    "refreshToken": "v-x_yZ8Q1wA2bC3dE4fG5hH6iJ7kK8lL9mN0oP1qR2s"
}
```

> **Using the Access Token:** For all further requests to your protected endpoints, the client must include the JWT Access Token in the HTTP `Authorization` header: `Authorization: Bearer eyJhbGciOiJIUzI1NiJ9...` and store the refresh token in safe storage

### 3. Refresh Expired Token
When the Access Token expires (resulting in an HTTP 401), the client sends the refresh token to this endpoint to receive a new access token without requiring the user to log in again.

**Request:** `POST /auth/refresh`
```json
{
    "refreshToken": "v-x_yZ8Q1wA2bC3dE4fG5hH6iJ7kK8lL9mN0oP1qR2s"
}
```
**Response (200 OK):**
```json
{
    "accessToken": "eyJhbGciOiJIUzI1NiJ9.NEW_TOKEN_DATA...",
    "refreshToken": "v-x_yZ8Q1wA2bC3dE4fG5hH6iJ7kK8lL9mN0oP1qR2s"
}
```

### 4. Logout
Revokes the user's active session by deleting the Refresh Token from the database. The client should also discard the Access Token on their end.

**Request:** `POST /auth/logout`
```json
{
    "refreshToken": "v-x_yZ8Q1wA2bC3dE4fG5hH6iJ7kK8lL9mN0oP1qR2s"
}
```
**Response (200 OK):**
```text
Logged out successfully
```
---

## Developer Convenience Annotations

aurthor2 replaces `SecurityContextHolder` boilerplate with clean, domain-specific annotations.

### Accessing the Logged-in User
Use `@CurrentUser` to instantly inject the authenticated user's details into your controller parameters.

```java
@GetMapping("/api/profile")
public String getProfile(@CurrentUser UserPrincipal user) {
    return "Hello, " + user.getUsername();
}
```

### Securing Endpoints (RBAC)
Apply these annotations to specific methods or entire controller classes:

*   `@AurthorAdminOnly` - Requires `ROLE_ADMIN`
*   `@AurthorUserOnly` - Requires `ROLE_USER`
*   `@AurthorAnyRole` - Requires either Admin or User roles

```java
@RestController
@RequestMapping("/api/admin")
@AurthorAdminOnly // Secures all endpoints in this class
public class AdminController {
    
    @DeleteMapping("/users/{id}")
    public void deleteUser(@PathVariable Long id) {
        // Only admins can reach this code
    }
}
```

---

## Database Schema

The module uses three relational tables with foreign key relationships.

#### `users` table
- **id** (PK): primary key, user ID
- **username**: unique username
- **password**: encrypted password (BCrypt)
- **enabled**: boolean flag

#### `roles` table
- **id** (PK): role ID
- **user_id** (FK): references `users(id)`. One user can have multiple roles.
- **role**: string value (e.g., `ROLE_USER`, `ROLE_ADMIN`)

#### `refresh_tokens` table
- **id** (PK): token ID
- **user_id** (FK): references `users(id)`.
- **token**: unique cryptographically secure Base64-URL string
- **expiry_date**: timestamp

### Sample Data Initialization
If `aurthor.security.jwt.init-demo-users: true` is set in your properties, two sample users are inserted using a `CommandLineRunner` method at startup. The database will immediately contain:

```text
USERS TABLE:

 enabled | id |                           password                           | username 
---------+----+--------------------------------------------------------------+----------
 t       |  1 | $2a$12$56WhrrNY4Nh8Fo366N4hHu9RmlXUEttFjtexsCzlPgPv3qLwusnWq | user1
 t       |  2 | $2a$12$JfEShUmUaPIaC4S1b02m.uRM2E0rbjoLchldvilULGyrHVysO4zmq | admin

ROLES TABLE:
 
 id | user_id |    role    
----+---------+------------
 1  |       1 | ROLE_USER
 2  |       2 | ROLE_ADMIN

REFRESH_TOKENS TABLE:
(Populated automatically when users log in)
```
