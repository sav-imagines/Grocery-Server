using System.Text.Json.Serialization;

namespace Grocery_Server.Controllers.GroceryListController;

[method: JsonConstructor]
public record AddToListItemDTO(Guid ItemId, Guid ListId, ushort Quantity);
