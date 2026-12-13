/*
 * Copyright © 2026 James Carman
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.jwcarman.bulla;

import static java.lang.constant.ConstantDescs.CD_Object;
import static java.lang.constant.ConstantDescs.CD_void;
import static java.lang.constant.ConstantDescs.INIT_NAME;
import static java.lang.constant.ConstantDescs.MTD_void;

import java.lang.classfile.ClassFile;
import java.lang.constant.ClassDesc;
import java.lang.constant.MethodTypeDesc;
import java.lang.invoke.MethodHandles;

/**
 * Throws a checked exception from code that does not declare it, as a hostile add-on compiled
 * elsewhere could. Java source cannot do that without an unchecked cast, so the one method that
 * does is generated as bytecode at runtime: {@code raise} is {@code aload_1; athrow}.
 */
public final class Sneaky {

  /** Throws its argument, declaring nothing. */
  public interface Raiser {

    /**
     * Throws {@code e}.
     *
     * @param e the exception, checked or not
     */
    void raise(Exception e);
  }

  private static final Raiser RAISER = create();

  private Sneaky() {}

  /**
   * Throws {@code e} without declaring it; never returns.
   *
   * @param e the exception
   * @param <T> whatever the caller needs, so it can be used as an expression
   * @return never
   */
  public static <T> T raise(Exception e) {
    RAISER.raise(e);
    throw new IllegalStateException("unreachable");
  }

  private static Raiser create() {
    var self = ClassDesc.of(Sneaky.class.getPackageName() + ".SneakyRaiser");
    byte[] bytes =
        ClassFile.of()
            .build(
                self,
                type ->
                    type.withFlags(ClassFile.ACC_PUBLIC | ClassFile.ACC_FINAL)
                        .withInterfaceSymbols(ClassDesc.of(Raiser.class.getName()))
                        .withMethodBody(
                            INIT_NAME,
                            MTD_void,
                            ClassFile.ACC_PUBLIC,
                            code ->
                                code.aload(0)
                                    .invokespecial(CD_Object, INIT_NAME, MTD_void)
                                    .return_())
                        .withMethodBody(
                            "raise",
                            MethodTypeDesc.of(CD_void, ClassDesc.of(Exception.class.getName())),
                            ClassFile.ACC_PUBLIC,
                            code -> code.aload(1).athrow()));
    try {
      var lookup = MethodHandles.lookup().defineHiddenClass(bytes, true);
      return (Raiser) lookup.lookupClass().getDeclaredConstructor().newInstance();
    } catch (ReflectiveOperationException e) {
      throw new IllegalStateException(e);
    }
  }
}
