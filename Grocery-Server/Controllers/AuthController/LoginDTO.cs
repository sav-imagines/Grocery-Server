using System.Text.Json.Serialization;

namespace Grocery_Server.Controllers.AuthController;

[method: JsonConstructor]
public record LoginDTO(string UserName, string Password);
