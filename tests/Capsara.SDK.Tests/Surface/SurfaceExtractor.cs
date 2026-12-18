#if NET6_0_OR_GREATER
using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using Capsara.SDK;

namespace Capsara.SDK.Tests.Surface
{
    /// <summary>
    /// Reads the public API of the SDK assembly by reflection and renders it as one line per public
    /// type and per public member, in the form the API surface manifest uses for .NET.
    /// </summary>
    internal static class SurfaceExtractor
    {
        private static readonly HashSet<string> IgnoredMethods = new HashSet<string>
        {
            "Equals", "GetHashCode", "ToString", "GetType", "Finalize", "MemberwiseClone",
            "<Clone>$", "PrintMembers", "Deconstruct",
        };

        private static readonly Dictionary<Type, string> Aliases = new Dictionary<Type, string>
        {
            [typeof(void)] = "void", [typeof(bool)] = "bool", [typeof(byte)] = "byte",
            [typeof(sbyte)] = "sbyte", [typeof(short)] = "short", [typeof(ushort)] = "ushort",
            [typeof(int)] = "int", [typeof(uint)] = "uint", [typeof(long)] = "long",
            [typeof(ulong)] = "ulong", [typeof(float)] = "float", [typeof(double)] = "double",
            [typeof(decimal)] = "decimal", [typeof(string)] = "string", [typeof(object)] = "object",
            [typeof(char)] = "char",
        };

        private static readonly NullabilityInfoContext Nullability = new NullabilityInfoContext();

        /// <summary>The public surface as sorted lines: <c>type Name kind</c> and <c>Owner::signature</c>.</summary>
        public static List<string> Extract()
        {
            var lines = new List<string>();
            var assembly = typeof(CapsaraClient).Assembly;
            foreach (var type in assembly.GetExportedTypes())
            {
                var owner = TypeName(type, null);
                lines.Add($"type {owner} {Kind(type)}");
                if (type.IsEnum)
                {
                    foreach (var name in Enum.GetNames(type))
                    {
                        var value = Convert.ToInt64(Enum.Parse(type, name), System.Globalization.CultureInfo.InvariantCulture);
                        lines.Add($"{owner}::{name} = {value}");
                    }
                    continue;
                }
                if (typeof(Delegate).IsAssignableFrom(type))
                {
                    var invoke = type.GetMethod("Invoke")!;
                    lines.Add($"{owner}::delegate({Parameters(invoke)}): {TypeName(invoke.ReturnType, Nullability.Create(invoke.ReturnParameter))}");
                    continue;
                }
                const BindingFlags flags = BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
                foreach (var ctor in type.GetConstructors(BindingFlags.Public | BindingFlags.Instance))
                {
                    lines.Add($"{owner}::.ctor({Parameters(ctor)})");
                }
                foreach (var method in type.GetMethods(flags))
                {
                    if (method.IsSpecialName || IgnoredMethods.Contains(method.Name)) continue;
                    if (method.GetCustomAttribute<CompilerGeneratedAttribute>() != null) continue;
                    var prefix = method.IsStatic ? "static " : string.Empty;
                    var obsolete = method.GetCustomAttribute<ObsoleteAttribute>() != null ? "[Obsolete] " : string.Empty;
                    var generic = method.IsGenericMethodDefinition
                        ? "<" + string.Join(", ", method.GetGenericArguments().Select(a => a.Name)) + ">"
                        : string.Empty;
                    var returns = TypeName(method.ReturnType, Nullability.Create(method.ReturnParameter));
                    lines.Add($"{owner}::{obsolete}{prefix}{method.Name}{generic}({Parameters(method)}): {returns}");
                }
                foreach (var property in type.GetProperties(flags))
                {
                    if (property.GetCustomAttribute<CompilerGeneratedAttribute>() != null) continue;
                    if (property.Name == "EqualityContract") continue;
                    var getter = property.GetMethod is { IsPublic: true };
                    var setter = property.SetMethod is { IsPublic: true };
                    var init = setter && property.SetMethod!.ReturnParameter.GetRequiredCustomModifiers()
                        .Any(m => m.FullName == "System.Runtime.CompilerServices.IsExternalInit");
                    var accessors = (getter ? "get; " : string.Empty) + (setter ? (init ? "init; " : "set; ") : string.Empty);
                    var isStatic = (property.GetMethod ?? property.SetMethod)!.IsStatic ? "static " : string.Empty;
                    var indexer = property.GetIndexParameters().Length > 0
                        ? "[" + string.Join(", ", property.GetIndexParameters().Select(p => TypeName(p.ParameterType, null))) + "]"
                        : string.Empty;
                    lines.Add($"{owner}::{isStatic}{property.Name}{indexer}: {TypeName(property.PropertyType, Nullability.Create(property))} {{ {accessors}}}");
                }
                foreach (var field in type.GetFields(flags))
                {
                    if (field.IsSpecialName) continue;
                    var modifier = field.IsLiteral ? "const " : field.IsInitOnly ? (field.IsStatic ? "static readonly " : "readonly ") : (field.IsStatic ? "static " : string.Empty);
                    var value = field.IsLiteral ? " = " + Literal(field.GetRawConstantValue()) : string.Empty;
                    lines.Add($"{owner}::{modifier}{field.Name}: {TypeName(field.FieldType, Nullability.Create(field))}{value}");
                }
                foreach (var evt in type.GetEvents(flags))
                {
                    lines.Add($"{owner}::event {evt.Name}: {TypeName(evt.EventHandlerType!, null)}");
                }
            }
            lines.Sort(StringComparer.Ordinal);
            return lines;
        }

        private static string Kind(Type type)
        {
            if (type.IsEnum) return "enum";
            if (type.IsInterface) return "interface";
            if (typeof(Delegate).IsAssignableFrom(type)) return "delegate";
            if (type.IsValueType) return "struct";
            var kind = type.IsAbstract && type.IsSealed ? "static class" : type.IsAbstract ? "abstract class" : "class";
            if (type.BaseType != null && type.BaseType != typeof(object) && type.BaseType != typeof(ValueType))
            {
                kind += " : " + TypeName(type.BaseType, null);
            }
            var interfaces = type.GetInterfaces()
                .Where(i => i.IsPublic && (type.BaseType == null || !i.IsAssignableFrom(type.BaseType)))
                .Select(i => TypeName(i, null))
                .OrderBy(n => n, StringComparer.Ordinal)
                .ToList();
            if (interfaces.Count > 0)
            {
                kind += (kind.Contains(" : ") ? ", " : " : ") + string.Join(", ", interfaces);
            }
            return kind;
        }

        private static string Parameters(MethodBase method)
        {
            return string.Join(", ", method.GetParameters().Select(p =>
            {
                var sb = new StringBuilder();
                if (p.GetCustomAttribute<ParamArrayAttribute>() != null) sb.Append("params ");
                if (p.IsOut) sb.Append("out ");
                else if (p.ParameterType.IsByRef) sb.Append("ref ");
                sb.Append(TypeName(p.ParameterType, Nullability.Create(p)));
                sb.Append(' ').Append(p.Name);
                if (p.HasDefaultValue)
                {
                    var isStruct = p.ParameterType.IsValueType && Nullable.GetUnderlyingType(p.ParameterType) == null;
                    sb.Append(" = ").Append(p.DefaultValue == null && isStruct ? "default" : Literal(p.DefaultValue));
                }
                return sb.ToString();
            }));
        }

        private static string Literal(object? value)
        {
            return value switch
            {
                null => "null",
                string s => "\"" + s + "\"",
                bool b => b ? "true" : "false",
                IFormattable f => f.ToString(null, System.Globalization.CultureInfo.InvariantCulture),
                _ => value.ToString() ?? "null",
            };
        }

        private static string TypeName(Type type, NullabilityInfo? nullability)
        {
            if (type.IsByRef) type = type.GetElementType()!;
            var underlying = Nullable.GetUnderlyingType(type);
            if (underlying != null) return TypeName(underlying, null) + "?";
            string name;
            if (Aliases.TryGetValue(type, out var alias))
            {
                name = alias;
            }
            else if (type.IsArray)
            {
                name = TypeName(type.GetElementType()!, nullability?.ElementType) + "[]";
            }
            else if (type.IsGenericParameter)
            {
                name = type.Name;
            }
            else if (type.IsGenericType)
            {
                var baseName = type.Name.Substring(0, type.Name.IndexOf('`'));
                var args = type.GetGenericArguments();
                var argNames = args.Select((a, i) => TypeName(a, nullability != null && i < nullability.GenericTypeArguments.Length ? nullability.GenericTypeArguments[i] : null));
                name = Outer(type) + baseName + "<" + string.Join(", ", argNames) + ">";
            }
            else
            {
                name = Outer(type) + type.Name;
            }
            if (!type.IsValueType && nullability != null && nullability.ReadState == NullabilityState.Nullable)
            {
                name += "?";
            }
            return name;
        }

        private static string Outer(Type type)
        {
            return type.IsNested && !type.IsGenericParameter ? TypeName(type.DeclaringType!, null) + "." : string.Empty;
        }
    }
}
#endif
