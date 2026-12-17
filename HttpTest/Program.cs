using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Encodings.Web;

namespace HttpTest
{

    //Помогалка
    // curl.exe -i -X POST http://localhost:5000/api/auth/register -H "Content-Type: application/json" -d '{\"userName\":\"anna\",\"password\":\"1234\"}'
    // curl.exe -i -X POST http://localhost:5000/api/auth/register -H "Content-Type: application/json" -d '{\"userName\":\"anna\",\"password\":\"1234\"}'
    // curl.exe -i -X POST http://localhost:5000/api/auth/login -H "Content-Type: application/json" -d '{\"userName\":\"anna\",\"password\":\"1234\"}'
    // curl.exe -i http://localhost:5000/api/users
    // curl.exe -i http://localhost:5000/api/users -H "Authorization: Bearer Токен из login"
    public record AuthRequest(string? UserName, string? Password);
    internal class Program
    {
        private static readonly ConcurrentDictionary<int, User> Users = new();
        private static readonly ConcurrentDictionary<string, int> Tokens = new();
        private static int _nextId = 0;

        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        };

        static async Task Main()
        {
            const string prefix = "http://localhost:5000/";
            using var listener = new HttpListener();
            listener.Prefixes.Add(prefix);
            listener.Start();

            Console.WriteLine($"Сервер запущен на {prefix}");
            Console.WriteLine("Нажмите Ctrl+C для остановки...\n");

            while (true)
            {
                var context = await listener.GetContextAsync();
                _ = Task.Run(() => HandleRequestAsync(context));
            }
        }

        private static async Task HandleRequestAsync(HttpListenerContext context)
        {
            var req = context.Request;
            var res = context.Response;
            string method = req.HttpMethod;
            string path = req.Url?.AbsolutePath.TrimEnd('/') ?? "";
            if (string.IsNullOrEmpty(path)) path = "/";

            try
            {
                // Маршрутизация
                if (method == "POST" && path == "/api/auth/register")
                {
                    await HandleRegister(req, res);
                }
                else if (method == "POST" && path == "/api/auth/login")
                {
                    await HandleLogin(req, res);
                }
                else if (method == "GET" && path == "/api/users")
                {
                    await HandleGetUsers(req, res);
                }
                else if (path.StartsWith("/api/users/") && int.TryParse(path["/api/users/".Length..], out int userId))
                {
                    if (method == "GET")
                        await HandleGetUserById(req, res, userId);
                    else if (method == "DELETE")
                        await HandleDeleteUser(req, res, userId);
                    else
                        await SendError(res, 404, "Маршрут не найден");
                }
                else
                {
                    await SendError(res, 404, "Маршрут не найден");
                }
            }
            catch (JsonException)
            {
                await SendError(res, 400, "Некорректный формат JSON");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[ERROR] {ex}");
                await SendError(res, 500, "Внутренняя ошибка сервера");
            }
            finally
            {
                Console.WriteLine($"{method} {req.Url?.PathAndQuery} -> {res.StatusCode}");
                res.Close();
            }
        }

        // --- Обработчики эндпоинтов ---

        private static async Task HandleRegister(HttpListenerRequest req, HttpListenerResponse res)
        {
            var dto = await ReadJsonBodyAsync<AuthRequest>(req);
            if (dto == null || string.IsNullOrWhiteSpace(dto.UserName) || string.IsNullOrWhiteSpace(dto.Password))
            {
                await SendError(res, 400, "Логин и пароль не могут быть пустыми");
                return;
            }

            string cleanName = dto.UserName.Trim();
            if (Users.Values.Any(u => u.UserName.Equals(cleanName, StringComparison.OrdinalIgnoreCase)))
            {
                await SendError(res, 409, "Пользователь с таким логином уже существует");
                return;
            }

            byte[] salt = RandomNumberGenerator.GetBytes(16);
            byte[] hash = HashPassword(dto.Password, salt);

            int id = Interlocked.Increment(ref _nextId);
            var user = new User
            {
                Id = id,
                UserName = cleanName,
                PasswordSalt = salt,
                PasswordHash = hash
            };

            Users[id] = user;
            await SendJson(res, 201, new { user.Id, user.UserName });
        }

        private static async Task HandleLogin(HttpListenerRequest req, HttpListenerResponse res)
        {
            var dto = await ReadJsonBodyAsync<AuthRequest>(req);
            if (dto == null || string.IsNullOrWhiteSpace(dto.UserName) || string.IsNullOrWhiteSpace(dto.Password))
            {
                await SendError(res, 401, "Неверный логин или пароль");
                return;
            }

            var user = Users.Values.FirstOrDefault(u => u.UserName.Equals(dto.UserName.Trim(), StringComparison.OrdinalIgnoreCase));
            if (user == null || !VerifyPassword(dto.Password, user.PasswordSalt, user.PasswordHash))
            {
                await SendError(res, 401, "Неверный логин или пароль");
                return;
            }

            string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            Tokens[token] = user.Id;

            await SendJson(res, 200, new { token, user });
        }

        private static async Task HandleGetUsers(HttpListenerRequest req, HttpListenerResponse res)
        {
            if (GetAuthenticatedUser(req) == null)
            {
                await SendError(res, 401, "Требуется авторизация (Bearer токен)");
                return;
            }

            string? search = req.QueryString["search"];
            IEnumerable<User> result = Users.Values.OrderBy(u => u.Id);

            if (!string.IsNullOrWhiteSpace(search))
            {
                result = result.Where(u => u.UserName.Contains(search, StringComparison.OrdinalIgnoreCase));
            }

            await SendJson(res, 200, result);
        }

        private static async Task HandleGetUserById(HttpListenerRequest req, HttpListenerResponse res, int targetId)
        {
            if (GetAuthenticatedUser(req) == null)
            {
                await SendError(res, 401, "Требуется авторизация");
                return;
            }

            if (!Users.TryGetValue(targetId, out var user))
            {
                await SendError(res, 404, "Пользователь не найден");
                return;
            }

            await SendJson(res, 200, user);
        }

        private static async Task HandleDeleteUser(HttpListenerRequest req, HttpListenerResponse res, int targetId)
        {
            var currentUser = GetAuthenticatedUser(req);
            if (currentUser == null)
            {
                await SendError(res, 401, "Требуется авторизация");
                return;
            }

            if (currentUser.Id != targetId)
            {
                await SendError(res, 403, "Запрещено удалять чужой аккаунт");
                return;
            }

            if (Users.TryRemove(targetId, out _))
            {
                // Удаляем все токены удаленного пользователя
                foreach (var kvp in Tokens.Where(t => t.Value == targetId).ToList())
                {
                    Tokens.TryRemove(kvp.Key, out _);
                }
                await SendJson(res, 200, new { message = "Аккаунт успешно удален" });
            }
            else
            {
                await SendError(res, 404, "Пользователь не найден");
            }
        }

        // --- Вспомогательные методы ---

        private static User? GetAuthenticatedUser(HttpListenerRequest req)
        {
            string? authHeader = req.Headers["Authorization"];
            if (string.IsNullOrWhiteSpace(authHeader) || !authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
                return null;

            string token = authHeader["Bearer ".Length..].Trim();
            if (Tokens.TryGetValue(token, out int userId) && Users.TryGetValue(userId, out var user))
                return user;

            return null;
        }

        private static byte[] HashPassword(string password, byte[] salt) =>
            Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, 100_000, HashAlgorithmName.SHA256, 32);

        private static bool VerifyPassword(string password, byte[] salt, byte[] expectedHash) =>
            CryptographicOperations.FixedTimeEquals(HashPassword(password, salt), expectedHash);

        private static async Task<T?> ReadJsonBodyAsync<T>(HttpListenerRequest req)
        {
            using var reader = new StreamReader(req.InputStream, req.ContentEncoding);
            string body = await reader.ReadToEndAsync();
            if (string.IsNullOrWhiteSpace(body)) return default;
            return JsonSerializer.Deserialize<T>(body, JsonOptions);
        }

        private static async Task SendJson(HttpListenerResponse res, int statusCode, object data)
        {
            res.StatusCode = statusCode;
            res.ContentType = "application/json; charset=utf-8";
            string json = JsonSerializer.Serialize(data, JsonOptions);
            byte[] buffer = Encoding.UTF8.GetBytes(json);
            res.ContentLength64 = buffer.Length;
            await res.OutputStream.WriteAsync(buffer);
        }



        private static Task SendError(HttpListenerResponse res, int statusCode, string message) =>
            SendJson(res, statusCode, new { error = message });
    }
}
