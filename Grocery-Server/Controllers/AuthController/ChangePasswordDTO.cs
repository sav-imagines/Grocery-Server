using System.Text.Json.Serialization;

namespace Grocery_Server.Controllers.AuthController;

[method: JsonConstructor]
public record ChangePasswordDTO(string Password, string NewPassword);
