using System.Text.Json.Serialization;

namespace Grocery_Server.Controllers.ItemController;

[method: JsonConstructor]
public record NewItemDTO(Guid CategoryId, string Name);
