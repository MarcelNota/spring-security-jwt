package com.marcelnota.moz.spring_security_jwt.data.entity;


import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Entity
@Getter
// @Setter vamos usar apenas nos campos que queremos modificar
// @AllArgsConstructor nao usaremos para nao dar possibilidade de criar se id pelo construtor,
// deve ser gerado so e somente pelo jpa/postgres
@NoArgsConstructor(access = AccessLevel.PROTECTED) // limita o acesso ao construtor sem argumentos.
@Table(name = "app_users")
public class AppUser {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Setter
    @Column(nullable = false, length = 100)
    private String name;

    @Setter
    @Column(nullable = false, unique = true, length = 150)
    private String email;

    @Setter
    @Column(nullable = false)
    private String password;

    @Setter
    @Column(nullable = false, length = 20)
    private String role;

    public AppUser(String name, String email,
                   String password, String role) {
        this.name = name;
        this.email = email;
        this.password = password;
        this.role = role;
    }

}
