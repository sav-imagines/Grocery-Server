using System.Text.Json.Serialization;

namespace Grocery_Server.Controllers.RequestController;

[method: JsonConstructor]
public record RequestedItemDTO(Guid ItemId, string Name, int Quantity);
