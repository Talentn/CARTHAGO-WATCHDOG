// The few UnityEngine names CarthagoBehaviour.cs uses, so that it can be type-checked
// without the Unity editor. Not part of the package and not shipped: a type check against
// these stubs says the component is valid C# against this surface, nothing about its
// behaviour inside Unity.
using System;

namespace UnityEngine
{
    public class Object { public static void DontDestroyOnLoad(Object o) { } }
    public class GameObject : Object { }
    public class Component : Object { public GameObject gameObject { get { return null; } } }
    public class Behaviour : Component { }
    public class MonoBehaviour : Behaviour { }
    public static class Application { public static string version { get { return "0"; } } }
    public static class Debug { public static void LogError(object o) { } }
    [AttributeUsage(AttributeTargets.Class)] public sealed class DisallowMultipleComponent : Attribute { }
    [AttributeUsage(AttributeTargets.Field)] public sealed class HeaderAttribute : Attribute { public HeaderAttribute(string s) { } }
    [AttributeUsage(AttributeTargets.Field)] public sealed class TooltipAttribute : Attribute { public TooltipAttribute(string s) { } }
}

namespace UnityEngine.Events
{
    public class UnityEvent { public void Invoke() { } }
    public class UnityEvent<T> { public void Invoke(T arg) { } }
}

namespace AOT
{
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class MonoPInvokeCallbackAttribute : Attribute { public MonoPInvokeCallbackAttribute(Type t) { } }
}
