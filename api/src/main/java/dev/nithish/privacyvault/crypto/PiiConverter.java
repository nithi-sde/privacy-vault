package dev.nithish.privacyvault.crypto;

import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Converter;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

/**
 * Transparent PII encryption for JPA (FR-5.1, security rule 5): the database only ever sees
 * v1:{ownerId}:{ciphertext}. Hibernate obtains this converter from Spring (SpringBeanContainer), so it can use
 * the key service; the provider is resolved lazily to avoid a cycle with the EntityManagerFactory.
 *
 * Dirty checking compares PiiValue records (owner + plaintext), not ciphertext, so an unchanged value is not
 * re-encrypted (and re-written with a new IV) on every flush.
 */
@Component
@Converter
public class PiiConverter implements AttributeConverter<PiiValue, String> {

    private final ObjectProvider<FieldCrypto> crypto;

    public PiiConverter(ObjectProvider<FieldCrypto> crypto) {
        this.crypto = crypto;
    }

    @Override
    public String convertToDatabaseColumn(PiiValue attribute) {
        if (attribute == null || attribute.isShredded()) {
            return null;
        }
        return crypto.getObject().encrypt(attribute.ownerId(), attribute.value());
    }

    @Override
    public PiiValue convertToEntityAttribute(String dbData) {
        if (dbData == null) {
            return null;
        }
        try {
            return new PiiValue(FieldCrypto.ownerOf(dbData), crypto.getObject().decrypt(dbData));
        } catch (KeyShreddedException e) {
            return PiiValue.shredded(FieldCrypto.ownerOf(dbData)); // erased: readable as "gone", not a crash
        }
    }
}
