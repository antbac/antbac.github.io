# CWE-863
applicability: native
context: Spring MVC

## Vulnerable
```java
@PutMapping("/documents/{id}")
public Document update(@PathVariable long id, @RequestBody DocumentUpdate body,
                       Authentication auth) {
    Document doc = documents.findById(id).orElseThrow();
>>>     if (!doc.getOwner().equals(auth.getName()) && !doc.isShared()) {
        throw new AccessDeniedException("not allowed");
    }
    doc.setContent(body.content());
    return documents.save(doc);
}
```

## Secure
```java
@PutMapping("/documents/{id}")
public Document update(@PathVariable long id, @RequestBody DocumentUpdate body,
                       Authentication auth) {
    Document doc = documents.findById(id).orElseThrow();
+++     boolean canEdit = doc.getOwner().equals(auth.getName())
+++             || doc.getEditors().contains(auth.getName());
+++     if (!canEdit) {
        throw new AccessDeniedException("not allowed");
    }
    doc.setContent(body.content());
    return documents.save(doc);
}
```

## Why
The check exists but answers the wrong question: "shared" means *readable* by others, yet this logic lets anyone *edit* any shared document.

## Fix
Check the specific permission needed for the action (edit vs. view). Centralizing rules in a policy class or a `PermissionEvaluator` keeps them consistent.
