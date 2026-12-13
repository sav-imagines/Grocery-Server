using System.Text.Json.Serialization;
using Grocery_Server.Models;

namespace Grocery_Server.Controllers.GroceryListController;

[method: JsonConstructor]
public record GroceryListDisplayDTO(Guid ListId, DateTime CreatedTime, int ItemsCount)
{
    public GroceryListDisplayDTO(GroceryList list)
        : this(list.Id, list.CreationTime, list.GroceryListItems?.Count ?? 0) { }
}
