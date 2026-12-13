using System.Text.Json.Serialization;

namespace Grocery_Server.Controllers.GroceryListController;

[method: JsonConstructor]
public record ListItemDisplayDTO(
    Guid Id,
    string Name,
    int Quantity,
    Guid CategoryId,
    string CategoryName
);
