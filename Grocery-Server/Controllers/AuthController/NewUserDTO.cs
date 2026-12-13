using System.Text.Json.Serialization;

namespace Grocery_Server.Controllers.AuthController;

[method: JsonConstructor]
public record NewUserDTO(string UserName, string Password, string Email, IFormFile? ProfilePicture);
