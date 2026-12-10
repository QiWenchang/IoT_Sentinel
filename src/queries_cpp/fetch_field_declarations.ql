/**
 * @name Field declarations near C/C++ source accesses
 * @description Navigation evidence for source field accesses and declarations; not proof of runtime values.
 * @kind table
 * @id iot/cpp-field-declarations
 */
import cpp
from FieldAccess access, Field field
where
  access.fromSource() and field = access.getTarget() and field.fromSource()
select access.getLocation().getFile().getRelativePath() as access_file,
  access.getLocation().getStartLine() as access_line,
  field.getName() as field_name,
  field.getLocation().getFile().getRelativePath() as declaration_file,
  field.getLocation().getStartLine() as declaration_line
