using System.Text.Json.Serialization;

namespace Grocery_Server.Controllers.Category;

// for renaming an item or category, has an ID and a new name

[method: JsonConstructor]
public record RenameCategoryDTO(Guid Id, string Name);
