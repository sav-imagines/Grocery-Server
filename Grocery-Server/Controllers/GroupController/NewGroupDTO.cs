using System.Text.Json.Serialization;

namespace Grocery_Server.Controllers.GroupController;

[method: JsonConstructor]
public record NewGroupDTO(string Name);
