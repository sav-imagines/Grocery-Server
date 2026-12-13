using System.Text.Json.Serialization;

namespace Grocery_Server.Controllers.GroceryListController;

[method: JsonConstructor]
public record CreateListItemDTO(Guid ItemId, ushort Quantity);
